/*
 * userland/libs/gdi32/gdi32.c — GDI surface for PE callers.
 *
 * Two HDC flavours coexist:
 *   - "Window DC" (returned by GetDC / GetWindowDC): the HDC bit-
 *     packs the HWND with GDI_TAG so later GDI calls can recover
 *     the target window. Draws on a window DC route through
 *     SYS_GDI_FILL_RECT / SYS_GDI_TEXT_OUT / SYS_GDI_RECTANGLE etc.
 *     to the kernel compositor's per-window display list.
 *   - "Memory DC" (returned by CreateCompatibleDC): the HDC is the
 *     bare kernel-allocated MemDC handle from
 *     `kernel/subsystems/win32/gdi_objects.cpp`. The matching
 *     bitmap (allocated by CreateCompatibleBitmap) attaches via
 *     SelectObject; BitBlt copies pixels mem→mem or mem→window
 *     through SYS_GDI_BITBLT_DC.
 *
 * COLORREF on the Win32 side is 0x00BBGGRR; the kernel repacks to
 * 0x00RRGGBB before framebuffer writes, so we pass the user's value
 * through verbatim.
 */

typedef int BOOL;
typedef unsigned int UINT;
typedef int INT;
typedef unsigned int DWORD;
typedef unsigned int COLORREF;
typedef void* HDC;
typedef void* HGDIOBJ;
typedef void* HBITMAP;
typedef void* HBRUSH;
typedef void* HFONT;
typedef void* HPEN;
typedef void* HANDLE;
typedef unsigned short wchar_t16;

typedef struct
{
    INT left, top, right, bottom;
} RECT;

/* --- Wave 25 pure helpers (shared with host unit tests) ---------- */

#define GDI32_R2_BLACK 1
#define GDI32_R2_NOTMERGEPEN 2
#define GDI32_R2_MASKNOTPEN 3
#define GDI32_R2_NOTCOPYPEN 4
#define GDI32_R2_MASKPENNOT 5
#define GDI32_R2_NOT 6
#define GDI32_R2_XORPEN 7
#define GDI32_R2_NOTMASKPEN 8
#define GDI32_R2_MASKPEN 9
#define GDI32_R2_NOTXORPEN 10
#define GDI32_R2_NOP 11
#define GDI32_R2_MERGENOTPEN 12
#define GDI32_R2_COPYPEN 13
#define GDI32_R2_MERGEPENNOT 14
#define GDI32_R2_MERGEPEN 15
#define GDI32_R2_WHITE 16

#define GDI32_STOCK_BASE 0xD000ULL
#define GDI32_STOCK_WHITE_BRUSH (GDI32_STOCK_BASE + 0ULL)
#define GDI32_STOCK_LTGRAY_BRUSH (GDI32_STOCK_BASE + 1ULL)
#define GDI32_STOCK_GRAY_BRUSH (GDI32_STOCK_BASE + 2ULL)
#define GDI32_STOCK_DKGRAY_BRUSH (GDI32_STOCK_BASE + 3ULL)
#define GDI32_STOCK_BLACK_BRUSH (GDI32_STOCK_BASE + 4ULL)
#define GDI32_STOCK_NULL_BRUSH (GDI32_STOCK_BASE + 5ULL)
#define GDI32_STOCK_DC_BRUSH (GDI32_STOCK_BASE + 18ULL)

/* Evaluate any of the 16 Win32 binary ROP2 modes over 24-bit COLORREF
 * RGB channels (pen P against destination D). */
static inline COLORREF gdi32_rop2_apply(INT rop2, COLORREF pen, COLORREF dst)
{
    const COLORREF p = pen & 0x00FFFFFFu;
    const COLORREF d = dst & 0x00FFFFFFu;
    switch (rop2)
    {
    case GDI32_R2_BLACK:
        return 0x00000000u;
    case GDI32_R2_NOTMERGEPEN:
        return (~(d | p)) & 0x00FFFFFFu;
    case GDI32_R2_MASKNOTPEN:
        return (d & ~p) & 0x00FFFFFFu;
    case GDI32_R2_NOTCOPYPEN:
        return (~p) & 0x00FFFFFFu;
    case GDI32_R2_MASKPENNOT:
        return (p & ~d) & 0x00FFFFFFu;
    case GDI32_R2_NOT:
        return (~d) & 0x00FFFFFFu;
    case GDI32_R2_XORPEN:
        return (d ^ p) & 0x00FFFFFFu;
    case GDI32_R2_NOTMASKPEN:
        return (~(d & p)) & 0x00FFFFFFu;
    case GDI32_R2_MASKPEN:
        return (d & p) & 0x00FFFFFFu;
    case GDI32_R2_NOTXORPEN:
        return (~(d ^ p)) & 0x00FFFFFFu;
    case GDI32_R2_NOP:
        return d;
    case GDI32_R2_MERGENOTPEN:
        return (d | ~p) & 0x00FFFFFFu;
    case GDI32_R2_COPYPEN:
        return p;
    case GDI32_R2_MERGEPENNOT:
        return (p | ~d) & 0x00FFFFFFu;
    case GDI32_R2_MERGEPEN:
        return (d | p) & 0x00FFFFFFu;
    case GDI32_R2_WHITE:
        return 0x00FFFFFFu;
    default:
        return p;
    }
}

/* Resolve a GetStockObject brush sentinel (WHITE_BRUSH..NULL_BRUSH,
 * DC_BRUSH) to its Win32 RGB COLORREF and null-brush flag. Returns 1 if
 * `handle` is a stock brush, 0 otherwise. */
static inline int gdi32_stock_brush_info(unsigned long long handle, COLORREF dc_brush_colour, COLORREF* out_colour,
                                         int* out_is_null)
{
    COLORREF c = 0u;
    int is_null = 0;
    switch (handle)
    {
    case GDI32_STOCK_WHITE_BRUSH:
        c = 0x00FFFFFFu;
        break;
    case GDI32_STOCK_LTGRAY_BRUSH:
        c = 0x00C0C0C0u;
        break;
    case GDI32_STOCK_GRAY_BRUSH:
        c = 0x00808080u;
        break;
    case GDI32_STOCK_DKGRAY_BRUSH:
        c = 0x00404040u;
        break;
    case GDI32_STOCK_BLACK_BRUSH:
        c = 0x00000000u;
        break;
    case GDI32_STOCK_NULL_BRUSH:
        c = 0x00000000u;
        is_null = 1;
        break;
    case GDI32_STOCK_DC_BRUSH:
        c = dc_brush_colour & 0x00FFFFFFu;
        break;
    default:
        return 0;
    }
    if (out_colour)
        *out_colour = c;
    if (out_is_null)
        *out_is_null = is_null;
    return 1;
}

/* Rows pad up to a 4-byte boundary. This is the calculation that
 * gets written as `w * bpp / 8` and then shears every 24bpp image. */
static inline unsigned gdi32_dib_stride(int w, unsigned bpp)
{
    if (w <= 0 || w > 0x07FFFFF0 || (bpp != 16u && bpp != 24u && bpp != 32u))
        return 0u;
    return (unsigned)((((unsigned long long)(unsigned)w * (unsigned long long)bpp + 31ULL) / 32ULL) * 4ULL);
}

/* DDB scanlines are WORD-aligned (2-byte boundary). */
static inline unsigned gdi32_ddb_stride(int w, unsigned bpp)
{
    if (w <= 0 || w > 0x07FFFFF0 || (bpp != 16u && bpp != 24u && bpp != 32u))
        return 0u;
    return (unsigned)((((unsigned long long)(unsigned)w * (unsigned long long)bpp + 15ULL) / 16ULL) * 2ULL);
}

/* Row count, independent of origin. Rejects 0 and INT32_MIN safely. */
static inline int gdi32_dib_rows(int h)
{
    if (h == 0 || h == (-2147483647 - 1))
        return 0;
    long long v = (long long)h;
    return (int)(v < 0 ? -v : v);
}

/* Validate and clamp a partial DIB scanline band [start_scan, start_scan + scan_lines)
 * against total image height `abs_h`. Returns 1 on valid non-empty band, 0 otherwise. */
static inline int gdi32_dib_band_clamp(int abs_h, UINT start_scan, UINT scan_lines, UINT* out_start, UINT* out_lines)
{
    if (abs_h <= 0 || scan_lines == 0u || start_scan >= (UINT)abs_h)
        return 0;
    const UINT avail = (UINT)abs_h - start_scan;
    const UINT clamped = (scan_lines > avail) ? avail : scan_lines;
    if (out_start)
        *out_start = start_scan;
    if (out_lines)
        *out_lines = clamped;
    return 1;
}

/* Map a top-down image row `sy_rel` (0..abs_h-1) into the 0-based row offset
 * within a DIB scanline band [band_start, band_start + band_lines).
 * Returns 1 if `sy_rel` falls inside the supplied band, 0 otherwise. */
static inline int gdi32_dib_band_row_index(int top_down, int abs_h, int sy_rel, UINT band_start, UINT band_lines,
                                           UINT* out_band_row)
{
    if (abs_h <= 0 || sy_rel < 0 || sy_rel >= abs_h || band_lines == 0u)
        return 0;
    const UINT full_scan = top_down ? (UINT)sy_rel : (UINT)(abs_h - 1 - sy_rel);
    if (full_scan < band_start || full_scan - band_start >= band_lines)
        return 0;
    if (out_band_row)
        *out_band_row = full_scan - band_start;
    return 1;
}

/* Unpack a single 24bpp BGR scanline into 32bpp BGRA (`0xFFRRGGBB` little-endian
 * DWORDs) with explicit row-byte bounds check. Returns 1 on success, 0 on error. */
static inline int gdi32_unpack_24bpp_row_to_bgra(const unsigned char* src_row, unsigned src_row_bytes, DWORD* dst_bgra,
                                                 int width)
{
    if (!src_row || !dst_bgra || width <= 0 || width > 0x07FFFFF0)
        return 0;
    if (src_row_bytes < (unsigned)width * 3u)
        return 0;
    for (int x = 0; x < width; ++x)
    {
        const unsigned off = (unsigned)x * 3u;
        dst_bgra[x] =
            ((DWORD)src_row[off]) | ((DWORD)src_row[off + 1u] << 8) | ((DWORD)src_row[off + 2u] << 16) | 0xFF000000u;
    }
    return 1;
}

/* Unpack a top-down WORD-aligned 24bpp DDB into a top-down 32bpp BGRA buffer.
 * Returns number of rows unpacked, or 0 on invalid dimensions. */
static inline int gdi32_unpack_24bpp_ddb_to_bgra(const unsigned char* src_bits, int width, int height, DWORD* dst_bgra)
{
    if (!src_bits || !dst_bgra || width <= 0 || height <= 0)
        return 0;
    const unsigned stride = gdi32_ddb_stride(width, 24u);
    if (stride == 0u)
        return 0;
    for (int y = 0; y < height; ++y)
    {
        const unsigned char* srow = src_bits + (unsigned long long)(unsigned)y * (unsigned long long)stride;
        DWORD* drow = dst_bgra + (unsigned long long)(unsigned)y * (unsigned long long)(unsigned)width;
        if (!gdi32_unpack_24bpp_row_to_bgra(srow, stride, drow, width))
            return 0;
    }
    return height;
}

/* Unpack a full or partial scanline band of a 24bpp DWORD-aligned DIB (bottom-up
 * if `height_signed > 0`, top-down if `height_signed < 0`) into a top-down 32bpp
 * BGRA buffer covering `width * abs(height_signed)` pixels.
 * Only rows belonging to [start_scan, start_scan + scan_lines) are written;
 * returns the number of scanlines unpacked, or 0 on bounds/format failure. */
#ifdef DUETOS_WAVE25_HOST_TEST
static inline int gdi32_unpack_24bpp_dib_to_bgra(const unsigned char* src_bits, unsigned long long src_bytes, int width,
                                                 int height_signed, UINT start_scan, UINT scan_lines, DWORD* dst_bgra,
                                                 unsigned dst_cap_pixels)
{
    const int abs_h = gdi32_dib_rows(height_signed);
    const unsigned stride = gdi32_dib_stride(width, 24u);
    UINT band_start = 0u;
    UINT band_lines = 0u;
    if (!src_bits || !dst_bgra || abs_h <= 0 || stride == 0u)
        return 0;
    if (!gdi32_dib_band_clamp(abs_h, start_scan, scan_lines, &band_start, &band_lines))
        return 0;
    const unsigned long long need_src = (unsigned long long)stride * (unsigned long long)band_lines;
    const unsigned long long need_px = (unsigned long long)(unsigned)width * (unsigned long long)(unsigned)abs_h;
    if (src_bytes < need_src || (unsigned long long)dst_cap_pixels < need_px)
        return 0;
    const int top_down = (height_signed < 0) ? 1 : 0;
    for (UINT k = 0u; k < band_lines; ++k)
    {
        const UINT full_scan = band_start + k;
        const UINT dst_y = top_down ? full_scan : ((UINT)abs_h - 1u - full_scan);
        const unsigned char* srow = src_bits + (unsigned long long)k * (unsigned long long)stride;
        DWORD* drow = dst_bgra + (unsigned long long)dst_y * (unsigned long long)(unsigned)width;
        if (!gdi32_unpack_24bpp_row_to_bgra(srow, stride, drow, width))
            return 0;
    }
    return (int)band_lines;
}
#endif

/* --- Clip / region pure helpers (shared with host unit tests) -----
 *
 * Growable rect lists, the exact band-sweep set algebra behind
 * CombineRgn and the DC clip engine, and the geometry the clipped
 * draw wrappers use (segment clip, glyph-run visibility, outline
 * edges), plus the small module heap they draw storage from. No
 * syscalls: the heap's page source is the two gdi32_os_pages_* hooks,
 * which the DLL backs with SYS_VIRTUAL_ALLOC and
 * tests/host/test_gdi32_clip_engine.cpp backs with malloc.
 *
 * Compiled for the DLL and for a host test that defines
 * DUETOS_GDI32_CLIP_HOST_TEST alongside DUETOS_WAVE25_HOST_TEST.
 *
 * Ownership: a GdiRectList owns its `heap` block (if any) and must
 * be released with gdi32_rl_clear. A zero-filled GdiRectList is a
 * valid empty list. Not thread-safe; callers own the list. */
#if !defined(DUETOS_WAVE25_HOST_TEST) || defined(DUETOS_GDI32_CLIP_HOST_TEST)

#include "gdi32_region.h"

#define GDI_RL_INLINE 8            /* rects stored without a heap block */
#define GDI_RL_GROW_STEP 32        /* heap capacity granularity, in rects */
#define GDI_RL_MAX_RECTS (1 << 20) /* hard ceiling: 16 MiB of rects */
#define GDI_RL_STACK_SCRATCH 256   /* ints of on-stack sweep scratch (1 KiB) */

/* Same numbering as the Win32 RGN_* combine modes. */
#define GDI_RL_OP_AND 1
#define GDI_RL_OP_OR 2
#define GDI_RL_OP_XOR 3
#define GDI_RL_OP_DIFF 4

typedef struct
{
    int count;
    int cap;          /* capacity of `heap`; 0 while the list is inline */
    GdiRgnRect* heap; /* owned; NULL while count <= GDI_RL_INLINE */
    GdiRgnRect inl[GDI_RL_INLINE];
} GdiRectList;

/* --- Module heap ---------------------------------------------------
 *
 * This DLL links no heap, and the kernel's VirtualAlloc table holds
 * only a few hundred regions per PROCESS (shared with the app's own
 * allocations), so spending one kernel region per grown rect list
 * would starve the application. Instead a small first-fit allocator
 * sub-divides a few large kernel blocks ("arenas").
 *
 * gdi32_os_pages_alloc / gdi32_os_pages_free are the only link to the
 * outside: the DLL backs them with SYS_VIRTUAL_ALLOC / SYS_VIRTUAL_FREE,
 * the host test with malloc. Blocks are 16-byte aligned and NOT
 * zeroed. A request larger than an arena gets a dedicated arena that
 * is handed back to the kernel when freed; standard arenas are kept
 * and reused for the life of the process (bounded by peak usage).
 *
 * Thread affinity: unsynchronised, like every pool in this module.
 * Cost: alloc walks the block headers of each arena (first fit with
 * lazy coalescing) -- tens to a few hundred headers; free is O(arenas). */
#define GDI_HEAP_ARENA_BYTES (64ULL * 1024ULL)
#define GDI_HEAP_MAX_BYTES (64ULL * 1024ULL * 1024ULL)

/* Test seam: a host test may define GDI32_HEAP_FAULT() to make the
 * next allocation fail. Always 0 in the DLL. */
#ifndef GDI32_HEAP_FAULT
#define GDI32_HEAP_FAULT() 0
#endif

typedef struct GdiHeapArena
{
    struct GdiHeapArena* next;
    unsigned long long bytes; /* whole arena, this header included */
} GdiHeapArena;

typedef struct
{
    unsigned long long size; /* block bytes, this header included; multiple of 16 */
    unsigned long long used; /* 1 while allocated */
} GdiHeapBlock;

/* Page source. Alloc returns NULL on failure, else a block aligned
 * to at least 16 bytes; free takes only what alloc returned. */
static void* gdi32_os_pages_alloc(unsigned long long bytes);
static void gdi32_os_pages_free(void* p);

static GdiHeapArena* g_gdi_heap_arenas;
static unsigned long long g_gdi_heap_live; /* blocks currently allocated */

/* First free block of `a` that can hold `need` bytes (header
 * included), merging runs of free neighbours as it walks. */
static inline void* gdi32_heap_carve(GdiHeapArena* a, unsigned long long need)
{
    unsigned char* base = (unsigned char*)a;
    unsigned long long off = sizeof(GdiHeapArena);
    while (off < a->bytes)
    {
        GdiHeapBlock* b = (GdiHeapBlock*)(void*)(base + off);
        if (!b->used)
        {
            while (off + b->size < a->bytes)
            {
                const GdiHeapBlock* nb = (const GdiHeapBlock*)(const void*)(base + off + b->size);
                if (nb->used)
                    break;
                b->size += nb->size;
            }
            if (b->size >= need)
            {
                if (b->size - need >= 2ULL * sizeof(GdiHeapBlock))
                {
                    GdiHeapBlock* rest = (GdiHeapBlock*)(void*)(base + off + need);
                    rest->size = b->size - need;
                    rest->used = 0ULL;
                    b->size = need;
                }
                b->used = 1ULL;
                ++g_gdi_heap_live;
                return (void*)(b + 1);
            }
        }
        off += b->size;
    }
    return (void*)0;
}

/* Allocate `bytes` (16-byte aligned, uninitialised). NULL when the
 * request is zero / over GDI_HEAP_MAX_BYTES or the page source is
 * exhausted. */
static inline void* gdi32_rl_mem_alloc(unsigned long long bytes)
{
    if (bytes == 0ULL || bytes > GDI_HEAP_MAX_BYTES)
        return (void*)0;
    if (GDI32_HEAP_FAULT())
        return (void*)0;
    const unsigned long long need = ((bytes + 15ULL) & ~15ULL) + sizeof(GdiHeapBlock);
    for (GdiHeapArena* a = g_gdi_heap_arenas; a; a = a->next)
    {
        void* p = gdi32_heap_carve(a, need);
        if (p)
            return p;
    }
    unsigned long long arena_bytes = need + sizeof(GdiHeapArena);
    if (arena_bytes < GDI_HEAP_ARENA_BYTES)
        arena_bytes = GDI_HEAP_ARENA_BYTES;
    arena_bytes = (arena_bytes + 4095ULL) & ~4095ULL;
    GdiHeapArena* a = (GdiHeapArena*)gdi32_os_pages_alloc(arena_bytes);
    if (!a)
        return (void*)0;
    a->bytes = arena_bytes;
    a->next = g_gdi_heap_arenas;
    g_gdi_heap_arenas = a;
    GdiHeapBlock* first = (GdiHeapBlock*)(void*)((unsigned char*)a + sizeof(GdiHeapArena));
    first->size = arena_bytes - sizeof(GdiHeapArena);
    first->used = 0ULL;
    return gdi32_heap_carve(a, need);
}

/* Free a block from gdi32_rl_mem_alloc (NULL is ignored). */
static inline void gdi32_rl_mem_free(void* p)
{
    if (!p)
        return;
    GdiHeapBlock* b = ((GdiHeapBlock*)p) - 1;
    b->used = 0ULL;
    --g_gdi_heap_live;
    /* A dedicated (oversize) arena holds exactly this one block, plus
     * at most a sliver; give it back once nothing in it is in use. */
    const unsigned long long addr = (unsigned long long)p;
    for (GdiHeapArena** link = &g_gdi_heap_arenas; *link; link = &(*link)->next)
    {
        GdiHeapArena* a = *link;
        const unsigned long long lo = (unsigned long long)(void*)a;
        if (addr <= lo || addr >= lo + a->bytes)
            continue;
        if (a->bytes > GDI_HEAP_ARENA_BYTES)
        {
            const unsigned char* base = (const unsigned char*)a;
            unsigned long long off = sizeof(GdiHeapArena);
            int busy = 0;
            while (off < a->bytes)
            {
                const GdiHeapBlock* blk = (const GdiHeapBlock*)(const void*)(base + off);
                if (blk->used)
                {
                    busy = 1;
                    break;
                }
                off += blk->size;
            }
            if (!busy)
            {
                *link = a->next;
                gdi32_os_pages_free(a);
            }
        }
        return;
    }
}

static inline void gdi32_rl_init(GdiRectList* l)
{
    l->count = 0;
    l->cap = 0;
    l->heap = (GdiRgnRect*)0;
}

static inline GdiRgnRect* gdi32_rl_data(GdiRectList* l)
{
    return l->heap ? l->heap : l->inl;
}

static inline const GdiRgnRect* gdi32_rl_cdata(const GdiRectList* l)
{
    return l->heap ? l->heap : l->inl;
}

/* Release any heap block and reset to the empty list. */
static inline void gdi32_rl_clear(GdiRectList* l)
{
    if (l->heap)
        gdi32_rl_mem_free(l->heap);
    gdi32_rl_init(l);
}

/* Ensure room for `need` rects, preserving the contents. Returns 1
 * on success; 0 (list untouched) if storage could not be obtained. */
static inline int gdi32_rl_reserve(GdiRectList* l, int need)
{
    const int have = l->heap ? l->cap : GDI_RL_INLINE;
    if (need <= have)
        return 1;
    if (need > GDI_RL_MAX_RECTS)
        return 0;
    int ncap = have * 2;
    if (ncap < need)
        ncap = need;
    ncap = ((ncap + GDI_RL_GROW_STEP - 1) / GDI_RL_GROW_STEP) * GDI_RL_GROW_STEP;
    GdiRgnRect* nb = (GdiRgnRect*)gdi32_rl_mem_alloc((unsigned long long)ncap * sizeof(GdiRgnRect));
    if (!nb)
        return 0;
    const GdiRgnRect* old = gdi32_rl_cdata(l);
    for (int i = 0; i < l->count; ++i)
        nb[i] = old[i];
    if (l->heap)
        gdi32_rl_mem_free(l->heap);
    l->heap = nb;
    l->cap = ncap;
    return 1;
}

/* Append one rect. Returns 0 (list untouched) on storage failure. */
static inline int gdi32_rl_push(GdiRectList* l, int left, int top, int right, int bottom)
{
    if (!gdi32_rl_reserve(l, l->count + 1))
        return 0;
    GdiRgnRect* d = gdi32_rl_data(l) + l->count;
    d->left = left;
    d->top = top;
    d->right = right;
    d->bottom = bottom;
    ++l->count;
    return 1;
}

/* Replace `dst` with a copy of src[0..n). `src` must not point into
 * `dst`. Returns 0 (dst untouched) on storage failure. */
static inline int gdi32_rl_assign(GdiRectList* dst, const GdiRgnRect* src, int n)
{
    if (n < 0)
        n = 0;
    if (n > GDI_RL_INLINE)
    {
        if (!gdi32_rl_reserve(dst, n))
            return 0;
    }
    else if (dst->heap)
    {
        gdi32_rl_mem_free(dst->heap);
        dst->heap = (GdiRgnRect*)0;
        dst->cap = 0;
    }
    GdiRgnRect* d = gdi32_rl_data(dst);
    for (int i = 0; i < n; ++i)
        d[i] = src[i];
    dst->count = n;
    return 1;
}

/* Transfer `src` into `dst` (releasing what `dst` held) and leave
 * `src` empty. Cannot fail. */
static inline void gdi32_rl_move(GdiRectList* dst, GdiRectList* src)
{
    if (dst->heap)
        gdi32_rl_mem_free(dst->heap);
    dst->heap = src->heap;
    dst->cap = src->cap;
    dst->count = src->count;
    if (!src->heap)
    {
        for (int i = 0; i < src->count; ++i)
            dst->inl[i] = src->inl[i];
    }
    gdi32_rl_init(src);
}

/* Ascending shell sort. No libc qsort in a freestanding DLL. */
static inline void gdi32_rl_sort_ints(int* v, int n)
{
    for (int gap = n / 2; gap > 0; gap /= 2)
    {
        for (int i = gap; i < n; ++i)
        {
            const int t = v[i];
            int j = i;
            while (j >= gap && v[j - gap] > t)
            {
                v[j] = v[j - gap];
                j -= gap;
            }
            v[j] = t;
        }
    }
}

/* Collect the x-extents of every rect that spans the scan band
 * [y0, y1) into `e` as sorted, merged [left, right) pairs. Overlapping
 * or touching extents merge, so the input rects need not be disjoint.
 * `e` must hold 2 * n ints. Returns the number of ints written. */
static inline int gdi32_rl_band_edges(const GdiRgnRect* r, int n, int y0, int y1, int* e)
{
    int k = 0;
    for (int i = 0; i < n; ++i)
    {
        if (r[i].right <= r[i].left || r[i].bottom <= r[i].top)
            continue;
        if (r[i].top > y0 || r[i].bottom < y1)
            continue;
        int j = k;
        while (j > 0 && e[2 * (j - 1)] > r[i].left)
        {
            e[2 * j] = e[2 * (j - 1)];
            e[2 * j + 1] = e[2 * (j - 1) + 1];
            --j;
        }
        e[2 * j] = r[i].left;
        e[2 * j + 1] = r[i].right;
        ++k;
    }
    int m = 0;
    for (int j = 0; j < k; ++j)
    {
        if (m > 0 && e[2 * j] <= e[2 * m - 1])
        {
            if (e[2 * j + 1] > e[2 * m - 1])
                e[2 * m - 1] = e[2 * j + 1];
        }
        else
        {
            e[2 * m] = e[2 * j];
            e[2 * m + 1] = e[2 * j + 1];
            ++m;
        }
    }
    return 2 * m;
}

static inline int gdi32_rl_op_state(int op, int in_a, int in_b)
{
    switch (op)
    {
    case GDI_RL_OP_AND:
        return (in_a && in_b) ? 1 : 0;
    case GDI_RL_OP_OR:
        return (in_a || in_b) ? 1 : 0;
    case GDI_RL_OP_XOR:
        return (in_a != in_b) ? 1 : 0;
    case GDI_RL_OP_DIFF:
        return (in_a && !in_b) ? 1 : 0;
    default:
        return 0;
    }
}

/* Exact set algebra `a OP b` by y-band sweep, written to `out` in
 * canonical form: bands in ascending y, rects within a band in
 * ascending x, horizontally maximal, and vertically adjacent bands
 * with identical x-extents merged. Two lists describing the same
 * point set therefore compare equal rect-for-rect, and the result is
 * the minimal banded decomposition -- there is no rect cap to fall
 * back from.
 *
 * `out` must not alias the storage `a` or `b` point at; whatever it
 * held is released. Inputs may be in any order and may overlap
 * (overlap counts once), so `a OR <empty>` canonicalises a list.
 *
 * Returns 1 on success. Returns 0 with `out` empty when storage ran
 * out or the operands exceed GDI_RL_MAX_RECTS.
 *
 * Cost: O(B * N) for B distinct y-edges and N input rects, plus the
 * y-edge sort. Allocation: none while na + nb <= 32 and the result
 * fits GDI_RL_INLINE; otherwise one scratch block and the result's
 * heap block. */
static inline int gdi32_rl_combine(GdiRectList* out, const GdiRgnRect* a, int na, const GdiRgnRect* b, int nb, int op)
{
    int stack_scratch[GDI_RL_STACK_SCRATCH];
    int* scratch = stack_scratch;
    int* heap_scratch = (int*)0;

    gdi32_rl_clear(out);
    if (na < 0)
        na = 0;
    if (nb < 0)
        nb = 0;
    if (na > GDI_RL_MAX_RECTS || nb > GDI_RL_MAX_RECTS)
        return 0;
    const int total = na + nb;
    if (total == 0)
        return 1;
    if (total * 8 > GDI_RL_STACK_SCRATCH)
    {
        heap_scratch = (int*)gdi32_rl_mem_alloc((unsigned long long)total * 8ULL * sizeof(int));
        if (!heap_scratch)
            return 0;
        scratch = heap_scratch;
    }
    int* ys = scratch;
    int* ea = scratch + 2 * total;
    int* eb = scratch + 4 * total;
    int* ex = scratch + 6 * total;

    int ny = 0;
    for (int i = 0; i < na; ++i)
    {
        if (a[i].right > a[i].left && a[i].bottom > a[i].top)
        {
            ys[ny++] = a[i].top;
            ys[ny++] = a[i].bottom;
        }
    }
    for (int i = 0; i < nb; ++i)
    {
        if (b[i].right > b[i].left && b[i].bottom > b[i].top)
        {
            ys[ny++] = b[i].top;
            ys[ny++] = b[i].bottom;
        }
    }
    gdi32_rl_sort_ints(ys, ny);
    int uy = 0;
    for (int i = 0; i < ny; ++i)
    {
        if (uy == 0 || ys[i] != ys[uy - 1])
            ys[uy++] = ys[i];
    }

    int ok = 1;
    int prev_start = -1; /* index in `out` of the previous emitted band */
    int prev_n = 0;
    int prev_bottom = 0;
    for (int yi = 0; yi + 1 < uy && ok; ++yi)
    {
        const int y0 = ys[yi];
        const int y1 = ys[yi + 1];
        const int ka = gdi32_rl_band_edges(a, na, y0, y1, ea);
        const int kb = gdi32_rl_band_edges(b, nb, y0, y1, eb);

        /* Merge-walk both sorted edge lists; an odd index means
         * "inside" that operand. Emitting only on a state change
         * yields horizontally maximal extents. */
        int i = 0;
        int j = 0;
        int inside = 0;
        int start = 0;
        int nx = 0;
        while (i < ka || j < kb)
        {
            int x;
            if (j >= kb || (i < ka && ea[i] <= eb[j]))
                x = ea[i];
            else
                x = eb[j];
            if (i < ka && ea[i] == x)
                ++i;
            if (j < kb && eb[j] == x)
                ++j;
            const int now = gdi32_rl_op_state(op, i & 1, j & 1);
            if (now && !inside)
            {
                start = x;
                inside = 1;
            }
            else if (!now && inside)
            {
                ex[nx++] = start;
                ex[nx++] = x;
                inside = 0;
            }
        }
        if (nx == 0)
            continue;

        const int band_n = nx / 2;
        int same = (prev_start >= 0 && prev_bottom == y0 && prev_n == band_n) ? 1 : 0;
        if (same)
        {
            const GdiRgnRect* d = gdi32_rl_cdata(out);
            for (int k = 0; k < band_n; ++k)
            {
                if (d[prev_start + k].left != ex[2 * k] || d[prev_start + k].right != ex[2 * k + 1])
                {
                    same = 0;
                    break;
                }
            }
        }
        if (same)
        {
            GdiRgnRect* d = gdi32_rl_data(out);
            for (int k = 0; k < band_n; ++k)
                d[prev_start + k].bottom = y1;
        }
        else
        {
            prev_start = out->count;
            prev_n = band_n;
            for (int k = 0; k < band_n; ++k)
            {
                if (!gdi32_rl_push(out, ex[2 * k], y0, ex[2 * k + 1], y1))
                {
                    ok = 0;
                    break;
                }
            }
        }
        prev_bottom = y1;
    }

    if (heap_scratch)
        gdi32_rl_mem_free(heap_scratch);
    if (!ok)
    {
        gdi32_rl_clear(out);
        return 0;
    }
    return 1;
}

/* 1 if the (pairwise-disjoint) rect list covers every pixel of `q`.
 * Disjointness makes the covered area the plain sum of the pieces. */
static inline int gdi32_rl_covers(const GdiRgnRect* r, int n, const GdiRgnRect* q)
{
    if (q->right <= q->left || q->bottom <= q->top)
        return 0;
    const unsigned long long need = (unsigned long long)((long long)q->right - (long long)q->left) *
                                    (unsigned long long)((long long)q->bottom - (long long)q->top);
    unsigned long long got = 0ULL;
    for (int i = 0; i < n; ++i)
    {
        const int l = q->left > r[i].left ? q->left : r[i].left;
        const int t = q->top > r[i].top ? q->top : r[i].top;
        const int rr = q->right < r[i].right ? q->right : r[i].right;
        const int bb = q->bottom < r[i].bottom ? q->bottom : r[i].bottom;
        if (rr > l && bb > t)
            got +=
                (unsigned long long)((long long)rr - (long long)l) * (unsigned long long)((long long)bb - (long long)t);
    }
    return got == need ? 1 : 0;
}

/* 64 x 64 -> 128-bit unsigned multiply from 32-bit limbs (no
 * __int128, so MSVC-buildable and free of compiler-rt libcalls a
 * freestanding DLL could not link). */
static inline void gdi32_mul_u64(unsigned long long a, unsigned long long b, unsigned long long* hi,
                                 unsigned long long* lo)
{
    const unsigned long long a0 = a & 0xFFFFFFFFULL;
    const unsigned long long a1 = a >> 32;
    const unsigned long long b0 = b & 0xFFFFFFFFULL;
    const unsigned long long b1 = b >> 32;
    const unsigned long long p00 = a0 * b0;
    const unsigned long long p01 = a0 * b1;
    const unsigned long long p10 = a1 * b0;
    const unsigned long long p11 = a1 * b1;
    const unsigned long long mid = (p00 >> 32) + (p01 & 0xFFFFFFFFULL) + (p10 & 0xFFFFFFFFULL);
    *lo = (p00 & 0xFFFFFFFFULL) | (mid << 32);
    *hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
}

/* Round-to-nearest a * b / c (ties away from zero) for c != 0 and
 * |b| <= |c|, magnitudes up to 2^62. Sign and magnitude are split;
 * with |a| = q*|c| + r the result is q*|b| + (r*|b| + |c|/2) / |c|,
 * where q*|b| <= |a| fits 64 bits and the 128-bit r*|b| term is
 * divided by shift-subtract. */
static inline long long gdi32_muldiv_round(long long a, long long b, long long c)
{
    int neg = 0;
    unsigned long long ua, ub, uc;
    if (a < 0)
    {
        neg ^= 1;
        ua = 0ULL - (unsigned long long)a;
    }
    else
    {
        ua = (unsigned long long)a;
    }
    if (b < 0)
    {
        neg ^= 1;
        ub = 0ULL - (unsigned long long)b;
    }
    else
    {
        ub = (unsigned long long)b;
    }
    if (c < 0)
    {
        neg ^= 1;
        uc = 0ULL - (unsigned long long)c;
    }
    else
    {
        uc = (unsigned long long)c;
    }
    const unsigned long long q = ua / uc;
    const unsigned long long r = ua % uc;

    unsigned long long hi, lo;
    gdi32_mul_u64(r, ub, &hi, &lo);
    const unsigned long long half = uc / 2ULL;
    lo += half;
    if (lo < half)
        ++hi;

    /* (hi:lo) / uc. The quotient is at most |b|, so it fits 64 bits;
     * the running remainder stays below uc <= 2^62, so the shift
     * cannot overflow. */
    unsigned long long rem = 0ULL;
    unsigned long long quo = 0ULL;
    for (int i = 127; i >= 0; --i)
    {
        const unsigned long long bit = (i >= 64) ? ((hi >> (i - 64)) & 1ULL) : ((lo >> i) & 1ULL);
        rem = (rem << 1) | bit;
        quo <<= 1;
        if (rem >= uc)
        {
            rem -= uc;
            quo |= 1ULL;
        }
    }
    const unsigned long long res = q * ub + quo;
    return neg ? -(long long)res : (long long)res;
}

/* Compare the fractions n1/d1 and n2/d2 (d1, d2 > 0; magnitudes up to
 * 2^62) exactly, by 128-bit cross-multiplication. Returns <0, 0, >0. */
static inline int gdi32_frac_cmp(long long n1, long long d1, long long n2, long long d2)
{
    const int s1 = (n1 < 0) ? -1 : 1;
    const int s2 = (n2 < 0) ? -1 : 1;
    if (s1 != s2)
        return s1 < s2 ? -1 : 1;
    const unsigned long long u1 = (n1 < 0) ? (0ULL - (unsigned long long)n1) : (unsigned long long)n1;
    const unsigned long long u2 = (n2 < 0) ? (0ULL - (unsigned long long)n2) : (unsigned long long)n2;
    unsigned long long h1, l1, h2, l2;
    gdi32_mul_u64(u1, (unsigned long long)d2, &h1, &l1);
    gdi32_mul_u64(u2, (unsigned long long)d1, &h2, &l2);
    int mag = 0;
    if (h1 != h2)
        mag = h1 < h2 ? -1 : 1;
    else if (l1 != l2)
        mag = l1 < l2 ? -1 : 1;
    return s1 < 0 ? -mag : mag;
}

/* Clip the pixel segment (x0,y0)-(x1,y1), both endpoints inclusive,
 * to the half-open rect `r`. On success writes endpoints that both
 * lie inside `r` and returns 1; returns 0 when no part is inside.
 *
 * Pixel (px, py) is the unit square centred on it, so the rect's
 * pixels span [left - 0.5, right - 0.5] x [top - 0.5, bottom - 0.5].
 * The ideal line is cut against THOSE half-pixel boundaries by exact
 * Liang-Barsky (doubled coordinates, parameters kept as fractions and
 * compared by cross-multiplication -- no rounding decides accept vs
 * reject), so a near-axis-aligned line that merely rounds into an
 * edge column is kept. The two surviving parameter values are then
 * evaluated from the ORIGINAL endpoints, rounded to the nearest
 * pixel, and clamped into the rect (a boundary tie can round one
 * pixel out).
 *
 * The clipped endpoints sit within one pixel of the unclipped
 * raster; a rasteriser restarted from them stays inside `r` (a rect
 * is convex). Axis-aligned segments are reproduced exactly. */
static inline int gdi32_clip_segment(int x0, int y0, int x1, int y1, const GdiRgnRect* r, int* ox0, int* oy0, int* ox1,
                                     int* oy1)
{
    if (r->right <= r->left || r->bottom <= r->top)
        return 0;
    const long long dx = (long long)x1 - (long long)x0;
    const long long dy = (long long)y1 - (long long)y0;
    /* Constraints p[k] * t <= q[k] in doubled coordinates. */
    long long p[4];
    long long q[4];
    p[0] = -2LL * dx;
    q[0] = 2LL * (long long)x0 - 2LL * (long long)r->left + 1LL;
    p[1] = 2LL * dx;
    q[1] = 2LL * (long long)r->right - 1LL - 2LL * (long long)x0;
    p[2] = -2LL * dy;
    q[2] = 2LL * (long long)y0 - 2LL * (long long)r->top + 1LL;
    p[3] = 2LL * dy;
    q[3] = 2LL * (long long)r->bottom - 1LL - 2LL * (long long)y0;

    long long en = 0, ed = 1; /* entering parameter tE = en / ed */
    long long ln = 1, ld = 1; /* leaving parameter  tL = ln / ld */
    for (int k = 0; k < 4; ++k)
    {
        if (p[k] == 0)
        {
            if (q[k] < 0)
                return 0; /* parallel to and outside this boundary */
            continue;
        }
        /* t = q/p with a positive denominator. */
        const long long tn = (p[k] < 0) ? -q[k] : q[k];
        const long long td = (p[k] < 0) ? -p[k] : p[k];
        if (p[k] < 0)
        {
            if (gdi32_frac_cmp(tn, td, en, ed) > 0)
            {
                en = tn;
                ed = td;
            }
        }
        else
        {
            if (gdi32_frac_cmp(tn, td, ln, ld) < 0)
            {
                ln = tn;
                ld = td;
            }
        }
    }
    if (gdi32_frac_cmp(en, ed, ln, ld) > 0)
        return 0;

    /* 0 <= tE <= tL <= 1 here, so |num| <= den as gdi32_muldiv_round
     * requires. */
    long long ax = (long long)x0 + gdi32_muldiv_round(dx, en, ed);
    long long ay = (long long)y0 + gdi32_muldiv_round(dy, en, ed);
    long long bx = (long long)x0 + gdi32_muldiv_round(dx, ln, ld);
    long long by = (long long)y0 + gdi32_muldiv_round(dy, ln, ld);
    const long long xmin = r->left, xmax = (long long)r->right - 1LL;
    const long long ymin = r->top, ymax = (long long)r->bottom - 1LL;
    ax = ax < xmin ? xmin : (ax > xmax ? xmax : ax);
    bx = bx < xmin ? xmin : (bx > xmax ? xmax : bx);
    ay = ay < ymin ? ymin : (ay > ymax ? ymax : ay);
    by = by < ymin ? ymin : (by > ymax ? ymax : by);
    *ox0 = (int)ax;
    *oy0 = (int)ay;
    *ox1 = (int)bx;
    *oy1 = (int)by;
    return 1;
}

/* Find the next run of consecutive glyph cells with at least one
 * pixel inside the rect list, scanning cells [*io_pos, len) of a
 * text run whose cell `i` occupies [x + i*cell, y, +cell, +cell).
 * On success returns 1 with the run in *out_start / *out_len and
 * *io_pos advanced past it; returns 0 when no visible cell remains.
 * Cells whose rect does not fit 32-bit coordinates are invisible. */
static inline int gdi32_text_next_run(const GdiRgnRect* r, int n, int x, int y, int len, int cell, int* io_pos,
                                      int* out_start, int* out_len)
{
    int i = *io_pos;
    int start = -1;
    for (; i < len; ++i)
    {
        const long long cl = (long long)x + (long long)i * (long long)cell;
        const long long cb = (long long)y + (long long)cell;
        int vis = 0;
        if (cl >= (-2147483647LL - 1LL) && cl + (long long)cell <= 2147483647LL && cb <= 2147483647LL)
        {
            GdiRgnRect q;
            q.left = (int)cl;
            q.top = y;
            q.right = (int)(cl + (long long)cell);
            q.bottom = (int)cb;
            vis = GdiRgnRectIn(r, n, &q);
        }
        if (vis)
        {
            if (start < 0)
                start = i;
        }
        else if (start >= 0)
        {
            break;
        }
    }
    *io_pos = i;
    if (start < 0)
        return 0;
    *out_start = start;
    *out_len = i - start;
    return 1;
}

/* Decompose the 1-pixel outline of [l, t, l+w, t+h) into at most four
 * pairwise-disjoint edge rects (top, bottom, left, right) -- the same
 * pixels the kernel's Rectangle primitive paints. Returns the count
 * written to `out` (0 for an empty or unrepresentable rect). */
static inline int gdi32_outline_edges(int l, int t, int w, int h, GdiRgnRect* out)
{
    if (w <= 0 || h <= 0)
        return 0;
    const long long r64 = (long long)l + (long long)w;
    const long long b64 = (long long)t + (long long)h;
    if (r64 > 2147483647LL || b64 > 2147483647LL)
        return 0;
    const int r = (int)r64;
    const int b = (int)b64;
    int n = 0;
    out[n].left = l;
    out[n].top = t;
    out[n].right = r;
    out[n].bottom = t + 1;
    ++n;
    if (h > 1)
    {
        out[n].left = l;
        out[n].top = b - 1;
        out[n].right = r;
        out[n].bottom = b;
        ++n;
    }
    if (h > 2)
    {
        out[n].left = l;
        out[n].top = t + 1;
        out[n].right = l + 1;
        out[n].bottom = b - 1;
        ++n;
        if (w > 1)
        {
            out[n].left = r - 1;
            out[n].top = t + 1;
            out[n].right = r;
            out[n].bottom = b - 1;
            ++n;
        }
    }
    return n;
}

#endif /* !DUETOS_WAVE25_HOST_TEST || DUETOS_GDI32_CLIP_HOST_TEST */

#ifndef DUETOS_WAVE25_HOST_TEST

#define SYS_GDI_FILL_RECT 65
#define SYS_GDI_TEXT_OUT 66
#define SYS_GDI_RECTANGLE 67
#define SYS_GDI_CLEAR 68
#define SYS_GDI_SET_TEXT_COLOR 114
#define SYS_GDI_SET_BK_COLOR 115
#define SYS_GDI_SET_BK_MODE 116
#define SYS_GDI_LINE 74
#define SYS_GDI_ELLIPSE 75
#define SYS_GDI_SET_PIXEL 76
#define SYS_GDI_DRAW_TEXT_W 126
/* Memory-DC + bitmap-backed object surface — backed by per-process
 * MemDC / Bitmap tables in `kernel/subsystems/win32/gdi_objects.cpp`.
 * The DC + bitmap handles returned by these calls live in the kernel
 * for the lifetime of the process; subsequent SelectObject /
 * BitBlt / DeleteDC / DeleteObject calls dispatch against those
 * tables. */
#define SYS_GDI_CREATE_COMPAT_DC 106
#define SYS_GDI_CREATE_COMPAT_BITMAP 107
#define SYS_GDI_SELECT_OBJECT 110
#define SYS_GDI_DELETE_DC 111
#define SYS_GDI_DELETE_OBJECT 112
#define SYS_GDI_BITBLT_DC 113
#define SYS_GDI_STRETCH_BLT_DC 117
#define SYS_GDI_CREATE_SOLID_BRUSH 108
#define SYS_GDI_CREATE_PEN 118
#define SYS_GDI_CREATE_FONT 225
#define SYS_GDI_GET_TEXT_METRICS 226
/* Pixel-DATA transfer (as opposed to draw commands). Six register
 * arguments, no struct — see kernel/subsystems/win32/gdi_dib.cpp. */
#define SYS_GDI_SET_DIBITS 214
#define SYS_GDI_GET_DIBITS 215
/* DIB sections need a user-visible pixel buffer of their own. */
#define SYS_VIRTUAL_ALLOC 199
#define SYS_VIRTUAL_FREE 200
#define GDI_MEM_COMMIT 0x1000u
#define GDI_MEM_RESERVE 0x2000u
#define GDI_MEM_RELEASE 0x8000u
#define GDI_PAGE_READWRITE 0x04u

/* tests/host/test_w3eg4_gdi32_dibits.c compiles the DLL body with these
 * five replaced by a syscall mock. */
#ifndef DUETOS_GDI32_HOST_SYSCALLS
static long long gdi32_syscall1(long n, long long a)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)n), "D"(a) : "memory");
    return rv;
}

static long long gdi32_syscall2(long n, long long a, long long b)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)n), "D"(a), "S"(b) : "memory");
    return rv;
}

static long long gdi32_syscall3(long n, long long a, long long b, long long c)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)n), "D"(a), "S"(b), "d"(c) : "memory");
    return rv;
}

static long long gdi32_syscall4(long n, long long a, long long b, long long c, long long d)
{
    long long rv;
    register long long r10 __asm__("r10") = d;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)n), "D"(a), "S"(b), "d"(c), "r"(r10) : "memory");
    return rv;
}

static long long gdi32_syscall6(long n, long long a, long long b, long long c, long long d, long long e, long long f)
{
    long long rv;
    register long long r10 __asm__("r10") = d;
    register long long r8 __asm__("r8") = e;
    register long long r9 __asm__("r9") = f;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "memory");
    return rv;
}
#endif /* !DUETOS_GDI32_HOST_SYSCALLS */

/* Encode the HWND inside the HDC pointer so later GDI calls can
 * recover it. Bit layout: HDC == (HWND | GDI_TAG). GDI_TAG keeps
 * the pointer obviously-non-null (Win32 callers null-check HDCs)
 * and distinguishable from a real memory address. */
#define GDI_TAG 0xDC00000000ULL

static HDC gdi32_hdc_from_hwnd(HANDLE hWnd)
{
    return (HDC)((unsigned long long)hWnd | GDI_TAG);
}

static HANDLE gdi32_hwnd_from_hdc(HDC dc)
{
    unsigned long long v = (unsigned long long)dc;
    if ((v & GDI_TAG) != GDI_TAG)
        return (HANDLE)0;
    return (HANDLE)(v & ~GDI_TAG);
}

/* The handle the kernel knows a DC by: the bare HWND for a window DC, the
 * value itself for a memory DC. Passing the tagged form makes the kernel
 * refuse the call. */
static unsigned long long gdi32_kernel_dc(HDC dc)
{
    const unsigned long long v = (unsigned long long)dc;
    return ((v & GDI_TAG) == GDI_TAG) ? (v & ~GDI_TAG) : v;
}

/* --- DC clip state (forward declarations) ------------------------
 *
 * The clip engine (per-DC clip-region pool + the SelectClipRgn /
 * ExtSelectClipRgn / IntersectClipRect / ExcludeClipRect family) is
 * defined with the Region API at the end of this file; the draw
 * wrappers above it consult these helpers. All return "draw
 * everything" answers when the DC has no clip region set. */
static int gdi32_clip_pt_visible(HDC dc, INT x, INT y);
static int gdi32_clip_rect_visible(HDC dc, INT l, INT t, INT r, INT b);
/* The DC's clip as a canonical (pairwise-disjoint, banded) rect list.
 * Sets *out_n to the rect count -- 0 is a legitimately EMPTY clip --
 * or to -1 when the DC has no clip at all (caller draws unclipped).
 * The pointer is borrowed: valid until the DC's clip next changes. */
static const GdiRgnRect* gdi32_clip_rects(HDC dc, int* out_n);
static void gdi32_clip_release(HDC dc);
static void gdi32_path_release(HDC dc);
static void gdi32_dc_release_pen(HDC dc);

/* Page source for the module heap (gdi32_rl_mem_alloc, above): whole
 * pages straight from the kernel. The heap asks for 64 KiB arenas,
 * so the rect lists and pool chunks together use only
 * a handful of the process's VirtualAlloc regions. NULL on failure;
 * callers fail the Win32 call rather than degrade. */
static void* gdi32_os_pages_alloc(unsigned long long bytes)
{
    const long long addr =
        gdi32_syscall4(SYS_VIRTUAL_ALLOC, (long long)bytes, (long long)(GDI_MEM_RESERVE | GDI_MEM_COMMIT),
                       (long long)GDI_PAGE_READWRITE, 0);
    return (void*)(unsigned long long)addr;
}

static void gdi32_os_pages_free(void* p)
{
    (void)gdi32_syscall3(SYS_VIRTUAL_FREE, (long long)(unsigned long long)p, 0, (long long)GDI_MEM_RELEASE);
}

/* --- ROP2 shadow -------------------------------------------------
 *
 * The kernel stores a per-DC rop2 for memory-DC drawing
 * (SYS_GDI_SET_ROP2); this user-side shadow answers GetROP2 and
 * evaluates all 16 Win32 ROP2 modes (including R2_NOT and R2_XORPEN)
 * against the DC's tracked background colour for window-DC drawing. */
static COLORREF g_bk_color = 0x00FFFFFFu;       /* RGB white — GDI default */
static COLORREF g_dc_brush_color = 0x00FFFFFFu; /* DC_BRUSH default */
static INT g_rop2 = GDI32_R2_COPYPEN;

static COLORREF gdi32_rop2_colour(COLORREF c)
{
    return gdi32_rop2_apply(g_rop2, c, g_bk_color);
}

/* --- DC management --- */
__declspec(dllexport) HDC GetDC(HANDLE hWnd)
{
    return gdi32_hdc_from_hwnd(hWnd);
}
__declspec(dllexport) HDC GetWindowDC(HANDLE hWnd)
{
    return gdi32_hdc_from_hwnd(hWnd);
}
__declspec(dllexport) INT ReleaseDC(HANDLE hWnd, HDC dc)
{
    (void)hWnd;
    /* Common-DC semantics: attributes (incl. the clip region, any path
     * and the selected pen width) reset between GetDC / ReleaseDC pairs. */
    gdi32_clip_release(dc);
    gdi32_path_release(dc);
    gdi32_dc_release_pen(dc);
    return 1;
}
/* CreateCompatibleDC — allocates a kernel-side MemDC (no pixel
 * backing yet; that arrives via SelectObject of a compatible
 * bitmap). The returned HDC is the bare kernel handle (NOT
 * GDI_TAG-wrapped) so gdi32_hwnd_from_hdc returns 0 — the
 * draw-into-window helpers correctly reject it, while
 * BitBlt / SelectObject / DeleteDC look it up against the
 * kernel MemDC table directly. */
__declspec(dllexport) HDC CreateCompatibleDC(HDC dc)
{
    long long hdc = gdi32_syscall1(SYS_GDI_CREATE_COMPAT_DC, (long long)(unsigned long long)dc);
    return (HDC)(unsigned long long)hdc;
}
__declspec(dllexport) BOOL DeleteDC(HDC dc)
{
    if (dc == (HDC)0)
        return 0;
    /* A recycled kernel DC handle must not inherit this DC's clip, path
     * or pen -- and an abandoned path bracket must not pin its slot. */
    gdi32_clip_release(dc);
    gdi32_path_release(dc);
    gdi32_dc_release_pen(dc);
    /* GDI_TAG-wrapped HDCs (window DCs) are not kernel-tracked;
     * succeed silently. Real memory DCs get released. */
    if (((unsigned long long)dc & GDI_TAG) == GDI_TAG)
        return 1;
    return gdi32_syscall1(SYS_GDI_DELETE_DC, (long long)(unsigned long long)dc) ? 1 : 0;
}
__declspec(dllexport) INT SaveDC(HDC dc)
{
    (void)dc;
    return 1;
}
__declspec(dllexport) BOOL RestoreDC(HDC dc, INT saved)
{
    (void)dc;
    (void)saved;
    return 1;
}

/* --- Object creation --- */

/* Brush colour side table.
 *
 * A kernel brush handle is an opaque index — the colour lives in the
 * kernel and there is no query syscall — but the window-DC fill paths
 * (FillRect / FrameRect) need the COLORREF on the user side, because
 * they pass a colour rather than a brush to the compositor. So each
 * kernel-backed brush records its colour here at creation.
 *
 * Sized to match the kernel's per-process brush ceiling, so a caller
 * that can get a kernel brush can always record it. */
#define GDI32_MAX_BRUSHES 16

typedef struct
{
    HBRUSH h; /* 0 == free slot */
    COLORREF c;
} GDI32_BRUSHCOLOUR;

static GDI32_BRUSHCOLOUR g_brush_colours[GDI32_MAX_BRUSHES];

static int gdi32_brush_remember(HBRUSH h, COLORREF c)
{
    int i;
    if (!h)
        return 0;
    for (i = 0; i < GDI32_MAX_BRUSHES; ++i)
    {
        if (!g_brush_colours[i].h)
        {
            g_brush_colours[i].h = h;
            g_brush_colours[i].c = c;
            return 1;
        }
    }
    return 0;
}

static int gdi32_brush_lookup(HBRUSH h, COLORREF* out)
{
    int i;
    if (!h)
        return 0;
    for (i = 0; i < GDI32_MAX_BRUSHES; ++i)
    {
        if (g_brush_colours[i].h == h)
        {
            *out = g_brush_colours[i].c;
            return 1;
        }
    }
    return 0;
}

/* HBITMAP geometry side table. Like brush colours, a bitmap's size lives
 * only in the kernel with no query syscall, but GetDIBits' header query
 * (bits == NULL, biBitCount == 0) has to report it. Every gdi32 bitmap
 * creator funnels through CreateCompatibleBitmap, which records it here;
 * DeleteObject forgets it. */
#define GDI32_MAX_BITMAP_GEOMS 64

typedef struct
{
    HBITMAP h; /* 0 == free slot */
    int w;
    int h_rows;
} GDI32_BITMAPGEOM;

static GDI32_BITMAPGEOM g_bitmap_geoms[GDI32_MAX_BITMAP_GEOMS];

static void gdi32_bitmap_remember(HBITMAP h, int w, int rows)
{
    if (!h)
        return;
    for (int i = 0; i < GDI32_MAX_BITMAP_GEOMS; ++i)
    {
        if (!g_bitmap_geoms[i].h)
        {
            g_bitmap_geoms[i].h = h;
            g_bitmap_geoms[i].w = w;
            g_bitmap_geoms[i].h_rows = rows;
            return;
        }
    }
    // GAP: past 64 live bitmaps the geometry is not recorded and GetDIBits' header query fails — revisit with a kernel bitmap-info query.
}

static int gdi32_bitmap_lookup(HBITMAP h, int* w, int* rows)
{
    if (!h)
        return 0;
    for (int i = 0; i < GDI32_MAX_BITMAP_GEOMS; ++i)
    {
        if (g_bitmap_geoms[i].h == h)
        {
            *w = g_bitmap_geoms[i].w;
            *rows = g_bitmap_geoms[i].h_rows;
            return 1;
        }
    }
    return 0;
}

static void gdi32_bitmap_forget(HBITMAP h)
{
    for (int i = 0; i < GDI32_MAX_BITMAP_GEOMS; ++i)
    {
        if (g_bitmap_geoms[i].h == h)
        {
            g_bitmap_geoms[i].h = (HBITMAP)0;
            return;
        }
    }
}

__declspec(dllexport) HBRUSH CreateSolidBrush(COLORREF clr);

static void gdi32_brush_forget(HBRUSH h)
{
    int i;
    for (i = 0; i < GDI32_MAX_BRUSHES; ++i)
    {
        if (g_brush_colours[i].h == h)
        {
            g_brush_colours[i].h = (HBRUSH)0;
            g_brush_colours[i].c = 0;
            return;
        }
    }
}

/* Pen width side table + per-DC selected pen-width table.
 *
 * The kernel stores pen width internally with no query syscall, and
 * WidenPath runs on the user side, so we mirror created HPEN widths and
 * per-DC selections here. Stock pens (WHITE_PEN=6, BLACK_PEN=7,
 * NULL_PEN=8 -> 0xD006..0xD008) default to width 1. */
#define GDI32_MAX_PENS 32
#define GDI32_MAX_DC_PENS 16

typedef struct
{
    HPEN h; /* 0 == free slot */
    INT width;
} GDI32_PENWIDTH;

typedef struct
{
    HDC dc; /* 0 == free slot */
    INT width;
} GDI32_DCPEN;

static GDI32_PENWIDTH g_pen_widths[GDI32_MAX_PENS];
static GDI32_DCPEN g_dc_pens[GDI32_MAX_DC_PENS];

static void gdi32_pen_remember(HPEN h, INT width)
{
    int i;
    int free_slot = -1;
    if (!h)
        return;
    if (width <= 0)
        width = 1;
    for (i = 0; i < GDI32_MAX_PENS; ++i)
    {
        if (g_pen_widths[i].h == h)
        {
            g_pen_widths[i].width = width;
            return;
        }
        if (free_slot < 0 && !g_pen_widths[i].h)
            free_slot = i;
    }
    if (free_slot >= 0)
    {
        g_pen_widths[free_slot].h = h;
        g_pen_widths[free_slot].width = width;
    }
}

static int gdi32_pen_lookup(HPEN h, INT* out_width)
{
    int i;
    unsigned long long v;
    if (!h)
        return 0;
    v = (unsigned long long)h;
    if (v == 0xD006ULL || v == 0xD007ULL || v == 0xD008ULL)
    {
        *out_width = 1;
        return 1;
    }
    for (i = 0; i < GDI32_MAX_PENS; ++i)
    {
        if (g_pen_widths[i].h == h)
        {
            *out_width = g_pen_widths[i].width;
            return 1;
        }
    }
    return 0;
}

static void gdi32_pen_forget(HPEN h)
{
    int i;
    if (!h)
        return;
    for (i = 0; i < GDI32_MAX_PENS; ++i)
    {
        if (g_pen_widths[i].h == h)
        {
            g_pen_widths[i].h = (HPEN)0;
            g_pen_widths[i].width = 0;
            return;
        }
    }
}

static void gdi32_dc_set_pen_width(HDC dc, INT width)
{
    int i;
    int free_slot = -1;
    if (!dc)
        return;
    if (width <= 0)
        width = 1;
    for (i = 0; i < GDI32_MAX_DC_PENS; ++i)
    {
        if (g_dc_pens[i].dc == dc)
        {
            g_dc_pens[i].width = width;
            return;
        }
        if (free_slot < 0 && !g_dc_pens[i].dc)
            free_slot = i;
    }
    if (free_slot >= 0)
    {
        g_dc_pens[free_slot].dc = dc;
        g_dc_pens[free_slot].width = width;
    }
}

static INT gdi32_dc_get_pen_width(HDC dc)
{
    int i;
    if (!dc)
        return 1;
    for (i = 0; i < GDI32_MAX_DC_PENS; ++i)
    {
        if (g_dc_pens[i].dc == dc)
            return g_dc_pens[i].width > 0 ? g_dc_pens[i].width : 1;
    }
    return 1;
}

static void gdi32_dc_release_pen(HDC dc)
{
    int i;
    if (!dc)
        return;
    for (i = 0; i < GDI32_MAX_DC_PENS; ++i)
    {
        if (g_dc_pens[i].dc == dc)
        {
            g_dc_pens[i].dc = (HDC)0;
            g_dc_pens[i].width = 0;
            return;
        }
    }
}

/* --- DIB support -------------------------------------------------
 *
 * A kernel surface is 32bpp BGRA and knows nothing about DIB layout;
 * SYS_GDI_SET_DIBITS / SYS_GDI_GET_DIBITS do the conversion. What
 * lives here is the Win32-shaped scaffolding around them: reading a
 * BITMAPINFOHEADER, computing the DWORD-padded stride the caller's
 * buffer actually uses, and — for CreateDIBSection — owning the
 * user-visible pixel buffer the caller writes into directly.
 *
 * Field offsets of BITMAPINFOHEADER (all little-endian, 40 bytes):
 *   0 biSize(u32) 4 biWidth(i32) 8 biHeight(i32) 12 biPlanes(u16)
 *   14 biBitCount(u16) 16 biCompression(u32) ...
 * Read byte-wise rather than through a struct: the caller's buffer
 * has no alignment guarantee, and the layout is identical on i386
 * and x86_64 so there is no struct-shape divergence to get wrong. */

static unsigned gdi32_rd32(const unsigned char* p)
{
    return (unsigned)p[0] | ((unsigned)p[1] << 8) | ((unsigned)p[2] << 16) | ((unsigned)p[3] << 24);
}
static unsigned gdi32_rd16(const unsigned char* p)
{
    return (unsigned)p[0] | ((unsigned)p[1] << 8);
}

#define GDI32_BI_RGB 0u
#define GDI32_BI_BITFIELDS 3u
#define GDI32_DIB_FMT_RGB565 0x10000u

/* Validate only the 40-byte BITMAPINFOHEADER geometry/bpp/compression without
 * reading past byte 39. Used by CreateDIBitmap on its bare BITMAPINFOHEADER*
 * parameter so a 40-byte BI_BITFIELDS header without trailing masks never
 * reads out of bounds. */
static int gdi32_dib_header_geometry(const void* hdr, int* out_w, int* out_h, unsigned* out_bpp)
{
    const unsigned char* p = (const unsigned char*)hdr;
    if (!p)
        return 0;
    if (gdi32_rd32(p) < 40u)
        return 0; /* BITMAPCOREHEADER (12 bytes) is not supported */
    const int w = (int)gdi32_rd32(p + 4);
    const int h = (int)gdi32_rd32(p + 8);
    const unsigned bpp = gdi32_rd16(p + 14);
    const unsigned comp = gdi32_rd32(p + 16);
    if (w <= 0 || h == 0 || h == (-2147483647 - 1))
        return 0;
    if (comp == GDI32_BI_RGB)
    {
        if (bpp != 16u && bpp != 24u && bpp != 32u)
            return 0;
    }
    else if (comp == GDI32_BI_BITFIELDS)
    {
        if (bpp != 16u)
            return 0;
    }
    else
    {
        return 0;
    }
    *out_w = w;
    *out_h = h;
    *out_bpp = bpp;
    return 1;
}

/* Pull width / height / bpp / format-flags out of a BITMAPINFOHEADER. Returns 0
 * if the header is absent, too small, or describes a format the kernel side
 * will refuse anyway. `out_h` keeps its SIGN — negative means a top-down DIB
 * and the kernel needs that, not its magnitude. For 16bpp BI_BITFIELDS, validates
 * the 3 DWORD masks at offsets 40/44/48: {0xF800, 0x07E0, 0x001F} selects RGB565
 * (`GDI32_DIB_FMT_RGB565`), {0x7C00, 0x03E0, 0x001F} selects RGB555 (`0`), and
 * any other mask or unsupported compression fails closed. */
static int gdi32_dib_header(const void* bi, int* out_w, int* out_h, unsigned* out_bpp, unsigned* out_flags)
{
    int w = 0, h = 0;
    unsigned bpp = 0u, flags = 0u;
    if (!gdi32_dib_header_geometry(bi, &w, &h, &bpp))
        return 0;
    const unsigned char* p = (const unsigned char*)bi;
    const unsigned comp = gdi32_rd32(p + 16);
    if (comp == GDI32_BI_BITFIELDS)
    {
        const unsigned rm = gdi32_rd32(p + 40);
        const unsigned gm = gdi32_rd32(p + 44);
        const unsigned bm = gdi32_rd32(p + 48);
        if (rm == 0xF800u && gm == 0x07E0u && bm == 0x001Fu)
            flags = GDI32_DIB_FMT_RGB565;
        else if (rm == 0x7C00u && gm == 0x03E0u && bm == 0x001Fu)
            flags = 0u;
        else
            return 0;
    }
    *out_w = w;
    *out_h = h;
    *out_bpp = bpp;
    if (out_flags)
        *out_flags = flags;
    return 1;
}

/* Upload `bits` into kernel bitmap `bmp`. Returns the number of
 * scanlines actually transferred, which is NOT always the number
 * requested: if the caller's buffer ends before the header says it
 * should, the kernel stops at the edge of the mapping rather than
 * reading on, and the short count is how the caller finds out. */
static int gdi32_push_dibits(HBITMAP bmp, const void* bits, int w, int h, unsigned bpp, unsigned fmt_flags)
{
    unsigned stride = gdi32_dib_stride(w, bpp);
    unsigned long long bytes;
    if (!bmp || !bits || !stride)
        return 0;
    bytes = (unsigned long long)stride * (unsigned long long)gdi32_dib_rows(h);
    return (int)gdi32_syscall6(SYS_GDI_SET_DIBITS, (long long)(unsigned long long)bmp,
                               (long long)(unsigned long long)bits, (long long)w, (long long)h,
                               (long long)(bpp | fmt_flags), (long long)bytes);
}

/* DIB sections the process owns. A section's defining property is
 * that the CALLER writes pixels straight into `bits` with no GDI call
 * in between, so the kernel surface cannot be kept in sync as it
 * happens — the bits are pushed down on the next BitBlt / StretchBlt
 * that reads the section (see gdi32_flush_dibsections).
 *
 * Fixed table rather than a heap: this DLL is freestanding, and 16
 * live sections is already more than a v0 Win32 app opens. */
#define GDI32_MAX_DIBSECTIONS 16

typedef struct
{
    HBITMAP bmp; /* kernel surface handle; 0 == free slot */
    void* bits;  /* user-visible pixel buffer (SYS_VIRTUAL_ALLOC) */
    unsigned long res_bytes;
    int w;
    int h; /* signed: keeps the origin convention */
    unsigned bpp;
    unsigned fmt_flags;
} GDI32_DIBSECTION;

static GDI32_DIBSECTION g_dibsections[GDI32_MAX_DIBSECTIONS];

static GDI32_DIBSECTION* gdi32_find_dibsection(HBITMAP bmp)
{
    int i;
    if (!bmp)
        return 0;
    for (i = 0; i < GDI32_MAX_DIBSECTIONS; ++i)
    {
        if (g_dibsections[i].bmp == bmp)
            return &g_dibsections[i];
    }
    return 0;
}

/* Push every live section's user bits into its kernel surface.
 * Called before a blit because that is the first moment the kernel
 * has to agree with what the caller drew. Sections the caller never
 * touched are re-pushed too — cheap next to the blit itself, and it
 * avoids a dirty-tracking scheme that would need a page-fault hook
 * this DLL has no way to install. */
static void gdi32_flush_dibsections(void)
{
    int i;
    for (i = 0; i < GDI32_MAX_DIBSECTIONS; ++i)
    {
        GDI32_DIBSECTION* s = &g_dibsections[i];
        if (s->bmp && s->bits)
            (void)gdi32_push_dibits(s->bmp, s->bits, s->w, s->h, s->bpp, s->fmt_flags);
    }
}

/* Release a DIB section's slot + user buffer. Returns 1 if `bmp` was
 * a section (the kernel surface still needs deleting by the caller). */
static int gdi32_release_dibsection(HBITMAP bmp)
{
    GDI32_DIBSECTION* s = gdi32_find_dibsection(bmp);
    if (!s)
        return 0;
    if (s->bits)
    {
        (void)gdi32_syscall3(SYS_VIRTUAL_FREE, (long long)(unsigned long long)s->bits, 0, (long long)GDI_MEM_RELEASE);
    }
    s->bmp = (HBITMAP)0;
    s->bits = (void*)0;
    s->res_bytes = 0;
    s->w = 0;
    s->h = 0;
    s->bpp = 0;
    s->fmt_flags = 0u;
    return 1;
}

__declspec(dllexport) HBITMAP CreateCompatibleBitmap(HDC dc, INT w, INT h)
{
    if (w <= 0 || h <= 0)
        return (HBITMAP)0;
    long long hbmp =
        gdi32_syscall3(SYS_GDI_CREATE_COMPAT_BITMAP, (long long)(unsigned long long)dc, (long long)w, (long long)h);
    gdi32_bitmap_remember((HBITMAP)(unsigned long long)hbmp, w, h);
    return (HBITMAP)(unsigned long long)hbmp;
}

/* CreateBitmap — allocate a surface and, when the caller supplies
 * them, seed it with `bits`.
 *
 * Win32 CreateBitmap takes a DDB, whose scanlines are WORD-aligned
 * and top-down, not the DWORD-aligned bottom-up DIB layout. 32bpp
 * DDBs push directly as top-down DIBs; 24bpp WORD-aligned DDB rows
 * are unpacked cleanly into a temporary 32bpp BGRA buffer before
 * upload. A NULL `bits` works at any depth because nothing is read. */
__declspec(dllexport) HBITMAP CreateBitmap(INT w, INT h, UINT planes, UINT bits_per_pel, const void* bits)
{
    HBITMAP bmp;
    if (w <= 0 || h <= 0 || planes != 1)
        return (HBITMAP)0;
    bmp = CreateCompatibleBitmap((HDC)0, w, h);
    if (!bmp)
        return (HBITMAP)0;
    if (bits && bits_per_pel == 32u)
    {
        /* Negative height: a DDB's first scanline is its top one. */
        (void)gdi32_push_dibits(bmp, bits, w, -h, 32u, 0u);
    }
    else if (bits && bits_per_pel == 24u)
    {
        const unsigned long long need = (unsigned long long)(unsigned)w * (unsigned long long)(unsigned)h * 4ULL;
        if (need > 0ULL && need <= 64ULL * 1024ULL * 1024ULL)
        {
            long long tmp =
                gdi32_syscall4(SYS_VIRTUAL_ALLOC, (long long)need, (long long)(GDI_MEM_RESERVE | GDI_MEM_COMMIT),
                               (long long)GDI_PAGE_READWRITE, 0);
            if (tmp != 0)
            {
                if (gdi32_unpack_24bpp_ddb_to_bgra((const unsigned char*)bits, w, h, (DWORD*)(unsigned long long)tmp) ==
                    h)
                {
                    (void)gdi32_push_dibits(bmp, (const void*)(unsigned long long)tmp, w, -h, 32u, 0u);
                }
                (void)gdi32_syscall3(SYS_VIRTUAL_FREE, tmp, 0, (long long)GDI_MEM_RELEASE);
            }
        }
    }
    return bmp;
}

/* CreateDIBSection — a surface whose pixels the caller writes to
 * directly. The user-side buffer is a real committed mapping, so a
 * caller that memsets it or draws into it with its own code works;
 * the kernel surface picks the bytes up on the next blit.
 *
 * GAP: `section` / `offset` (backing a DIB with a file mapping) are
 * ignored — revisit when a PE passes a non-NULL section. */
__declspec(dllexport) HBITMAP CreateDIBSection(HDC dc, const void* bi, UINT usage, void** bits, HANDLE section,
                                               DWORD offset)
{
    int w = 0, h = 0, i;
    unsigned bpp = 0, fmt_flags = 0u, stride;
    unsigned long long need;
    long long base;
    HBITMAP bmp;
    GDI32_DIBSECTION* slot = 0;

    (void)dc;
    (void)usage;
    (void)section;
    (void)offset;
    if (bits)
        *bits = (void*)0;
    if (!gdi32_dib_header(bi, &w, &h, &bpp, &fmt_flags))
        return (HBITMAP)0;
    stride = gdi32_dib_stride(w, bpp);
    if (!stride)
        return (HBITMAP)0;
    need = (unsigned long long)stride * (unsigned long long)gdi32_dib_rows(h);

    for (i = 0; i < GDI32_MAX_DIBSECTIONS; ++i)
    {
        if (!g_dibsections[i].bmp)
        {
            slot = &g_dibsections[i];
            break;
        }
    }
    if (!slot)
        return (HBITMAP)0;

    bmp = CreateCompatibleBitmap((HDC)0, w, gdi32_dib_rows(h));
    if (!bmp)
        return (HBITMAP)0;

    base = gdi32_syscall4(SYS_VIRTUAL_ALLOC, (long long)need, (long long)(GDI_MEM_RESERVE | GDI_MEM_COMMIT),
                          (long long)GDI_PAGE_READWRITE, 0);
    if (!base)
    {
        gdi32_bitmap_forget(bmp);
        (void)gdi32_syscall1(SYS_GDI_DELETE_OBJECT, (long long)(unsigned long long)bmp);
        return (HBITMAP)0;
    }

    slot->bmp = bmp;
    slot->bits = (void*)(unsigned long long)base;
    slot->res_bytes = (unsigned long)need;
    slot->w = w;
    slot->h = h;
    slot->bpp = bpp;
    slot->fmt_flags = fmt_flags;
    if (bits)
        *bits = slot->bits;
    return bmp;
}

/* CreateDIBitmap — a compatible surface seeded from a DIB. Unlike
 * CreateDIBSection the caller gets no pointer back, so this is a
 * one-shot upload. CBM_INIT (0x04) selects "copy the bits"; without
 * it the surface is simply left zeroed. */
__declspec(dllexport) HBITMAP CreateDIBitmap(HDC dc, const void* header, DWORD init, const void* bits, const void* bi,
                                             UINT usage)
{
    int w = 0, h = 0;
    unsigned bpp = 0u;
    int src_w = 0, src_h = 0;
    unsigned src_bpp = 0u, fmt_flags = 0u;
    const int want_init = ((init & 0x04u) != 0u && bits != (const void*)0);
    HBITMAP bmp;

    (void)dc;
    (void)usage;
    /* Parse `header` strictly within its 40-byte BITMAPINFOHEADER bounds;
     * never read BI_BITFIELDS mask DWORDs past byte 39 of `header`. */
    if (!gdi32_dib_header_geometry(header, &w, &h, &bpp))
        return (HBITMAP)0;
    if (want_init)
    {
        if (bi != (const void*)0)
        {
            if (!gdi32_dib_header(bi, &src_w, &src_h, &src_bpp, &fmt_flags))
                return (HBITMAP)0;
        }
        else
        {
            /* No BITMAPINFO supplied: BI_RGB needs no mask table, while
             * BI_BITFIELDS cannot be unpacked without `bi` masks. */
            if (gdi32_rd32((const unsigned char*)header + 16) != GDI32_BI_RGB)
                return (HBITMAP)0;
            src_w = w;
            src_h = h;
            src_bpp = bpp;
            fmt_flags = 0u;
        }
    }
    bmp = CreateCompatibleBitmap((HDC)0, w, gdi32_dib_rows(h));
    if (!bmp)
        return (HBITMAP)0;
    if (want_init)
        (void)gdi32_push_dibits(bmp, bits, src_w, src_h, src_bpp, fmt_flags);
    return bmp;
}

/* SetDIBits / GetDIBits — explicit full-image and partial scanline-band
 * transfer pair. Both return the number of scanlines actually moved.
 * Partial bands (start != 0 or scans < |biHeight|) stage through a
 * temporary full-image DIB buffer so non-band rows are preserved intact
 * and bounds are strictly clamped to |biHeight|. */
__declspec(dllexport) INT SetDIBits(HDC dc, HBITMAP bmp, UINT start, UINT scans, const void* bits, const void* bi,
                                    UINT usage)
{
    int w = 0, h = 0;
    unsigned bpp = 0u, fmt_flags = 0u;
    UINT band_start = 0u, band_lines = 0u;

    (void)dc;
    (void)usage;
    if (!bmp || !bits || !gdi32_dib_header(bi, &w, &h, &bpp, &fmt_flags))
        return 0;
    const int rows = gdi32_dib_rows(h);
    if (!gdi32_dib_band_clamp(rows, start, scans, &band_start, &band_lines))
        return 0;
    if (band_start == 0u && band_lines == (UINT)rows)
        return (INT)gdi32_push_dibits(bmp, bits, w, h, bpp, fmt_flags);

    const unsigned stride = gdi32_dib_stride(w, bpp);
    if (!stride)
        return 0;
    const unsigned long long full_bytes = (unsigned long long)stride * (unsigned long long)(unsigned)rows;
    if (full_bytes == 0ULL || full_bytes > 64ULL * 1024ULL * 1024ULL)
        return 0;
    long long stage_addr =
        gdi32_syscall4(SYS_VIRTUAL_ALLOC, (long long)full_bytes, (long long)(GDI_MEM_RESERVE | GDI_MEM_COMMIT),
                       (long long)GDI_PAGE_READWRITE, 0);
    if (!stage_addr)
        return 0;
    unsigned char* stage = (unsigned char*)(unsigned long long)stage_addr;
    (void)gdi32_syscall6(SYS_GDI_GET_DIBITS, (long long)(unsigned long long)bmp, stage_addr, (long long)w, (long long)h,
                         (long long)(bpp | fmt_flags), (long long)full_bytes);
    const unsigned long long band_off = (unsigned long long)band_start * (unsigned long long)stride;
    const unsigned long long band_bytes = (unsigned long long)band_lines * (unsigned long long)stride;
    const unsigned char* src = (const unsigned char*)bits;
    for (unsigned long long i = 0ULL; i < band_bytes; ++i)
        stage[band_off + i] = src[i];
    const int pushed = gdi32_push_dibits(bmp, stage, w, h, bpp, fmt_flags);
    (void)gdi32_syscall3(SYS_VIRTUAL_FREE, stage_addr, 0, (long long)GDI_MEM_RELEASE);
    return (pushed > 0) ? (INT)band_lines : 0;
}

__declspec(dllexport) INT GetDIBits(HDC dc, HBITMAP bmp, UINT start, UINT scans, void* bits, void* bi, UINT usage)
{
    int w = 0, h = 0;
    unsigned bpp = 0u, fmt_flags = 0u, stride;
    unsigned long long bytes;
    long long moved;
    UINT band_start = 0u, band_lines = 0u;

    (void)dc;
    (void)usage;
    if (!bmp || !bi)
        return 0;
    /* Header query: bits == NULL with biBitCount == 0 asks GDI to describe
     * the bitmap. Fill the BITMAPINFOHEADER from the recorded geometry as a
     * bottom-up 32bpp BI_RGB DIB (the kernel surface's native layout). */
    if (!bits && gdi32_rd32((const unsigned char*)bi) >= 40u && gdi32_rd16((const unsigned char*)bi + 14) == 0u)
    {
        int bw = 0, brows = 0;
        if (!gdi32_bitmap_lookup(bmp, &bw, &brows))
            return 0;
        unsigned char* hdr = (unsigned char*)bi;
        /* BITMAPINFOHEADER after the caller's biSize: biWidth @4, biHeight
         * @8, biPlanes @12 + biBitCount @14, biCompression @16, biSizeImage
         * @20, XPelsPerMeter / YPelsPerMeter / ClrUsed / ClrImportant @24..39. */
        unsigned fields[9];
        fields[0] = (unsigned)bw;
        fields[1] = (unsigned)brows;
        fields[2] = 1u | (32u << 16);
        fields[3] = GDI32_BI_RGB;
        fields[4] = gdi32_dib_stride(bw, 32u) * (unsigned)brows;
        for (int f = 5; f < 9; ++f)
            fields[f] = 0u;
        for (int f = 0; f < 9; ++f)
        {
            for (int b = 0; b < 4; ++b)
                hdr[4 + 4 * f + b] = (unsigned char)(fields[f] >> (8 * b));
        }
        return brows;
    }
    if (!gdi32_dib_header(bi, &w, &h, &bpp, &fmt_flags))
        return 0;
    const int rows = gdi32_dib_rows(h);
    /* Win32 contract: a NULL `bits` with a complete header means "just
     * validate / size it". Report the height. */
    if (!bits)
        return rows;
    if (!gdi32_dib_band_clamp(rows, start, scans, &band_start, &band_lines))
        return 0;
    stride = gdi32_dib_stride(w, bpp);
    if (!stride)
        return 0;
    bytes = (unsigned long long)stride * (unsigned long long)(unsigned)rows;
    if (band_start == 0u && band_lines == (UINT)rows)
    {
        moved =
            gdi32_syscall6(SYS_GDI_GET_DIBITS, (long long)(unsigned long long)bmp, (long long)(unsigned long long)bits,
                           (long long)w, (long long)h, (long long)(bpp | fmt_flags), (long long)bytes);
        return (INT)moved;
    }
    if (bytes == 0ULL || bytes > 64ULL * 1024ULL * 1024ULL)
        return 0;
    long long stage_addr =
        gdi32_syscall4(SYS_VIRTUAL_ALLOC, (long long)bytes, (long long)(GDI_MEM_RESERVE | GDI_MEM_COMMIT),
                       (long long)GDI_PAGE_READWRITE, 0);
    if (!stage_addr)
        return 0;
    moved = gdi32_syscall6(SYS_GDI_GET_DIBITS, (long long)(unsigned long long)bmp, stage_addr, (long long)w,
                           (long long)h, (long long)(bpp | fmt_flags), (long long)bytes);
    if (moved > 0)
    {
        const unsigned char* stage = (const unsigned char*)(unsigned long long)stage_addr;
        const unsigned long long band_off = (unsigned long long)band_start * (unsigned long long)stride;
        const unsigned long long band_bytes = (unsigned long long)band_lines * (unsigned long long)stride;
        unsigned char* dst = (unsigned char*)bits;
        for (unsigned long long i = 0ULL; i < band_bytes; ++i)
            dst[i] = stage[band_off + i];
    }
    (void)gdi32_syscall3(SYS_VIRTUAL_FREE, stage_addr, 0, (long long)GDI_MEM_RELEASE);
    return (moved > 0) ? (INT)band_lines : 0;
}
__declspec(dllexport) HBRUSH CreateBrushIndirect(const void* lb)
{
    if (!lb)
        return (HBRUSH)0;
    /* LOGBRUSH = { UINT style; COLORREF color; ULONG_PTR hatch; } */
    const unsigned* b = (const unsigned*)lb;
    return CreateSolidBrush((COLORREF)b[1]);
}

/* CreateSolidBrush — a REAL kernel brush.
 *
 * This used to hand back a userland sentinel (0xB<COLORREF>) and
 * never call SYS_GDI_CREATE_SOLID_BRUSH, even though the kernel has
 * implemented it all along. The consequence was quiet and total: the
 * kernel could not resolve the sentinel, so SelectObject left the
 * memory DC's brush unset, and every PatBlt / Rectangle / Ellipse
 * into an off-screen surface painted the implicit WHITE_BRUSH
 * regardless of what the app asked for. Nothing returned an error;
 * the pixels were just the wrong colour.
 *
 * The sentinel survives as the fallback, because the window-DC fill
 * paths (FillRect / FrameRect) decode the colour straight out of the
 * handle and must keep working if the kernel brush table is full. */
__declspec(dllexport) HBRUSH CreateSolidBrush(COLORREF clr)
{
    long long h = gdi32_syscall1(SYS_GDI_CREATE_SOLID_BRUSH, (long long)(unsigned long long)clr);
    if (h != 0 && gdi32_brush_remember((HBRUSH)(unsigned long long)h, clr))
        return (HBRUSH)(unsigned long long)h;
    if (h != 0)
    {
        /* Out of side-table slots: releasing the kernel brush keeps
         * the two tables from drifting, and the sentinel still
         * carries the colour for the window-DC paths. */
        (void)gdi32_syscall1(SYS_GDI_DELETE_OBJECT, h);
    }
    return (HBRUSH)(0xB0000000ULL | (unsigned long long)clr);
}
/* CreatePen — a REAL kernel pen. Same story as CreateSolidBrush: the
 * kernel has backed SYS_GDI_CREATE_PEN since it landed, but this
 * returned NULL, so SelectObject had nothing to select and every
 * LineTo / Rectangle outline into a memory DC drew in the implicit
 * BLACK_PEN whatever colour the app chose. */
__declspec(dllexport) HPEN CreatePen(INT style, INT width, COLORREF clr)
{
    long long h =
        gdi32_syscall3(SYS_GDI_CREATE_PEN, (long long)style, (long long)width, (long long)(unsigned long long)clr);
    if (h != 0)
        gdi32_pen_remember((HPEN)(unsigned long long)h, width);
    return (HPEN)(unsigned long long)h;
}

/* CreatePenIndirect — create a logical pen from a LOGPEN struct:
 *   offset 0: UINT     lopnStyle
 *   offset 4: POINT    lopnWidth  (LONG x, LONG y — x is width)
 *   offset 12: COLORREF lopnColor */
__declspec(dllexport) HPEN CreatePenIndirect(const void* lplgpn)
{
    if (!lplgpn)
        return (HPEN)0;
    const unsigned char* b = (const unsigned char*)lplgpn;
    const INT style = (INT)gdi32_rd32(b + 0);
    const INT width = (INT)gdi32_rd32(b + 4);
    const COLORREF clr = (COLORREF)gdi32_rd32(b + 12);
    return CreatePen(style, width, clr);
}

/* ExtCreatePen — create a cosmetic or geometric pen from a LOGBRUSH.
 *   LOGBRUSH: offset 0 lbStyle(u32), offset 4 lbColor(COLORREF). */
__declspec(dllexport) HPEN ExtCreatePen(DWORD iPenStyle, DWORD cWidth, const void* plbrush, DWORD cStyle,
                                        const DWORD* pstyle)
{
    (void)cStyle;
    (void)pstyle;
    if (!plbrush)
        return (HPEN)0;
    const unsigned char* b = (const unsigned char*)plbrush;
    const COLORREF clr = (COLORREF)gdi32_rd32(b + 4);
    return CreatePen((INT)(iPenStyle & 0x000000FFu), (INT)cWidth, clr);
}
__declspec(dllexport) HFONT CreateFontA(INT h, INT w, INT esc, INT orient, INT weight, DWORD italic, DWORD underline,
                                        DWORD strikeout, DWORD charset, DWORD out_prec, DWORD clip_prec, DWORD quality,
                                        DWORD pitch, const char* face)
{
    (void)w;
    (void)esc;
    (void)orient;
    (void)underline;
    (void)strikeout;
    (void)out_prec;
    (void)clip_prec;
    (void)quality;
    (void)pitch;

    /* Pack the arguments into the struct the kernel expects. */
    struct
    {
        unsigned long long height;
        unsigned long long font_weight;
        unsigned long long is_italic;
        unsigned long long font_charset;
        char face_name[32];
    } args;
    args.height = (unsigned long long)(h < 0 ? -h : h);
    args.font_weight = (unsigned long long)weight;
    args.is_italic = italic ? 1ULL : 0ULL;
    args.font_charset = (unsigned long long)(unsigned char)charset;
    /* Copy face name. */
    int i = 0;
    if (face)
    {
        for (; i < 31 && face[i]; ++i)
            args.face_name[i] = face[i];
    }
    args.face_name[i] = '\0';

    long long result = gdi32_syscall1(SYS_GDI_CREATE_FONT, (long long)(unsigned long long)&args);
    return (HFONT)(unsigned long long)result;
}
__declspec(dllexport) HFONT CreateFontW(INT h, INT w, INT esc, INT orient, INT weight, DWORD italic, DWORD underline,
                                        DWORD strikeout, DWORD charset, DWORD out_prec, DWORD clip_prec, DWORD quality,
                                        DWORD pitch, const wchar_t16* face)
{
    char face_a[32];
    int i = 0;
    if (face)
    {
        for (; i < 31 && face[i] != 0; ++i)
            face_a[i] = (face[i] < 0x80u) ? (char)face[i] : '?';
    }
    face_a[i] = '\0';
    return CreateFontA(h, w, esc, orient, weight, italic, underline, strikeout, charset, out_prec, clip_prec, quality,
                       pitch, face_a);
}
__declspec(dllexport) HFONT CreateFontIndirectA(const void* lf)
{
    if (!lf)
        return (HFONT)0;
    const unsigned char* b = (const unsigned char*)lf;
    INT h = (INT)gdi32_rd32(b + 0);
    INT w = (INT)gdi32_rd32(b + 4);
    INT esc = (INT)gdi32_rd32(b + 8);
    INT orient = (INT)gdi32_rd32(b + 12);
    INT weight = (INT)gdi32_rd32(b + 16);
    return CreateFontA(h, w, esc, orient, weight, b[20], b[21], b[22], b[23], b[24], b[25], b[26], b[27],
                       (const char*)(b + 28));
}
__declspec(dllexport) HFONT CreateFontIndirectW(const void* lf)
{
    if (!lf)
        return (HFONT)0;
    const unsigned char* b = (const unsigned char*)lf;
    INT h = (INT)gdi32_rd32(b + 0);
    INT w = (INT)gdi32_rd32(b + 4);
    INT esc = (INT)gdi32_rd32(b + 8);
    INT orient = (INT)gdi32_rd32(b + 12);
    INT weight = (INT)gdi32_rd32(b + 16);
    return CreateFontW(h, w, esc, orient, weight, b[20], b[21], b[22], b[23], b[24], b[25], b[26], b[27],
                       (const wchar_t16*)(const void*)(b + 28));
}

__declspec(dllexport) HGDIOBJ GetStockObject(INT idx)
{
    /* Stock objects 0..18. Font indices (13=SYSTEM_FONT,
     * 16=SYSTEM_FIXED_FONT) need a real kernel handle because
     * SelectObject must route them as HFONT. Other indices return
     * a sentinel handle (0xD000 + idx). */
    if (idx < 0 || idx > 18)
        return (HGDIOBJ)0;
    if (idx == 13 || idx == 16)
    {
        long long h = gdi32_syscall1(109 /* SYS_GDI_GET_STOCK_OBJECT */, (long long)idx);
        if (h != 0)
            return (HGDIOBJ)(unsigned long long)h;
    }
    return (HGDIOBJ)(unsigned long long)(0xD000 + idx);
}
/* Current-brush shadow for the user-side fill paths.
 *
 * Records kernel-backed solid brushes, 0xB<COLORREF> fallback sentinels,
 * and stock brushes (WHITE_BRUSH..NULL_BRUSH and DC_BRUSH) so FillPath /
 * FillRect / FrameRect / GetObject always resolve real RGB colours. */
static HBRUSH g_cur_brush = (HBRUSH)0;

__declspec(dllexport) COLORREF SetDCBrushColor(HDC dc, COLORREF clr)
{
    (void)dc;
    COLORREF prev = g_dc_brush_color;
    g_dc_brush_color = clr & 0x00FFFFFFu;
    return prev;
}

__declspec(dllexport) COLORREF GetDCBrushColor(HDC dc)
{
    (void)dc;
    return g_dc_brush_color;
}

__declspec(dllexport) HGDIOBJ SelectObject(HDC dc, HGDIOBJ obj)
{
    if (obj == (HGDIOBJ)0)
        return (HGDIOBJ)0;
    /* Record solid brushes, 0xB<COLORREF> sentinels, and stock brushes
     * (WHITE_BRUSH..NULL_BRUSH, DC_BRUSH) so user-side fills know the colour. */
    {
        COLORREF brush_col = 0u;
        int brush_null = 0;
        const unsigned long long obj_bits = (unsigned long long)obj;
        if ((obj_bits & 0xF0000000ULL) == 0xB0000000ULL || gdi32_brush_lookup((HBRUSH)obj, &brush_col) ||
            gdi32_stock_brush_info(obj_bits, g_dc_brush_color, &brush_col, &brush_null))
        {
            g_cur_brush = (HBRUSH)obj;
        }
        (void)brush_col;
        (void)brush_null;
    }
    /* Track selected pen width per DC for WidenPath. */
    {
        INT pen_w = 1;
        if (gdi32_pen_lookup((HPEN)obj, &pen_w))
            gdi32_dc_set_pen_width(dc, pen_w);
    }
    /* GDI_TAG-wrapped HDCs (window DCs) don't have an in-kernel DC
     * table entry for most object types — return a sentinel. But font
     * handles (tag 0x05) must route through the kernel so the per-
     * window DC state records the selection for GetTextMetrics / text
     * drawing. For other types the kernel has no window-DC brush/pen
     * state yet, so we keep the sentinel path. */
    if (((unsigned long long)dc & GDI_TAG) == GDI_TAG)
    {
        unsigned long long obj_val = (unsigned long long)obj;
        if ((obj_val & 0x0F000000ULL) == 0x05000000ULL)
        {
            /* Font handle on a window DC — route through kernel.
             * Pass the raw HWND (strip GDI_TAG) since the kernel's
             * GdiSelectObject expects a plain window handle for the
             * window-DC path. */
            unsigned long long hwnd = (unsigned long long)dc & ~GDI_TAG;
            long long prev = gdi32_syscall3(SYS_GDI_SELECT_OBJECT, (long long)hwnd, (long long)obj_val, 0);
            if (prev == 0)
                return (HGDIOBJ)(unsigned long long)0xD0FFEDULL;
            return (HGDIOBJ)(unsigned long long)prev;
        }
        return (HGDIOBJ)(unsigned long long)0xD0FFEDULL;
    }
    long long prev =
        gdi32_syscall3(SYS_GDI_SELECT_OBJECT, (long long)(unsigned long long)dc, (long long)(unsigned long long)obj, 0);
    if (prev == 0)
        return (HGDIOBJ)(unsigned long long)0xD0FFEDULL;
    return (HGDIOBJ)(unsigned long long)prev;
}
/* Defined with the Region API near the end of the file: frees a
 * user-mode region's pool slot. Returns 1 if `obj` was one of our
 * region handles (so DeleteObject doesn't fall through to the
 * kernel-bitmap branch), 0 otherwise. */
static int gdi32_region_delete(HGDIOBJ obj);

__declspec(dllexport) BOOL DeleteObject(HGDIOBJ obj)
{
    if (obj == (HGDIOBJ)0)
        return 0;
    /* Brushes / pens / stocks — sentinel handles, no kernel state.
     * Brushes carry tag 0xB...; pens / stock objects use small
     * sentinels; only kernel-allocated bitmaps need to be released
     * via the syscall. Treat any handle that isn't obviously a
     * kernel-table handle (i.e. >= 0x100 and not in the brush /
     * stock tag ranges) as a kernel bitmap. */
    unsigned long long v = (unsigned long long)obj;
    if ((v & 0xF0000000ULL) == 0xB0000000ULL)
        return 1; /* brush sentinel */
    if (v < 0x100)
        return 1; /* stock-object sentinel range */
    if (v >= GDI32_STOCK_BASE && v <= GDI32_STOCK_DC_BRUSH)
        return 1; /* GetStockObject sentinel — never deleted */
    if (v == 0xD0FFEDULL)
        return 1; /* SelectObject "prev" sentinel */
    if (gdi32_region_delete(obj))
        return 1; /* user-mode region — freed its pool slot */
    /* A DIB section owns a user-side pixel mapping as well as the
     * kernel surface. Release the mapping first, then fall through
     * so the surface itself is deleted exactly once. */
    (void)gdi32_release_dibsection((HBITMAP)obj);
    /* Drop the brush colour and pen width records too, so recycled
     * kernel handles cannot inherit a previous object's attributes. */
    gdi32_brush_forget((HBRUSH)obj);
    gdi32_pen_forget((HPEN)obj);
    gdi32_bitmap_forget((HBITMAP)obj);
    return gdi32_syscall1(SYS_GDI_DELETE_OBJECT, (long long)v) ? 1 : 0;
}
static INT gdi32_get_object_common(HGDIOBJ obj, INT cb, void* buf)
{
    if (!obj)
        return 0;
    COLORREF col = 0u;
    int is_null = 0;
    int is_brush = 0;
    const unsigned long long v = (unsigned long long)obj;
    if (gdi32_stock_brush_info(v, g_dc_brush_color, &col, &is_null))
    {
        is_brush = 1;
    }
    else if (gdi32_brush_lookup((HBRUSH)obj, &col))
    {
        is_brush = 1;
    }
    else if ((v & 0xF0000000ULL) == 0xB0000000ULL)
    {
        col = (COLORREF)(v & 0x00FFFFFFULL);
        is_brush = 1;
    }
    if (is_brush)
    {
        struct
        {
            UINT lbStyle;
            COLORREF lbColor;
            unsigned long long lbHatch;
        } lb;
        lb.lbStyle = is_null ? 1u /* BS_NULL */ : 0u /* BS_SOLID */;
        lb.lbColor = col;
        lb.lbHatch = 0ULL;
        const INT full = (INT)sizeof(lb);
        if (!buf)
            return full;
        if (cb <= 0)
            return 0;
        const INT n = (cb < full) ? cb : full;
        const unsigned char* src = (const unsigned char*)&lb;
        unsigned char* dst = (unsigned char*)buf;
        for (INT i = 0; i < n; ++i)
            dst[i] = src[i];
        return n;
    }
    return 0;
}

__declspec(dllexport) INT GetObjectA(HGDIOBJ obj, INT cb, void* buf)
{
    return gdi32_get_object_common(obj, cb, buf);
}
__declspec(dllexport) INT GetObjectW(HGDIOBJ obj, INT cb, void* buf)
{
    return gdi32_get_object_common(obj, cb, buf);
}

/* Recover brush colour from stock sentinels, the kernel brush side
 * table, or 0xB<COLORREF> fallback sentinels. */
static COLORREF gdi32_brush_colour(HBRUSH br)
{
    unsigned long long v = (unsigned long long)br;
    COLORREF c = 0u;
    int is_null = 0;
    if (gdi32_stock_brush_info(v, g_dc_brush_color, &c, &is_null))
        return c;
    if (gdi32_brush_lookup(br, &c))
        return c;
    if ((v & 0xF0000000ULL) != 0xB0000000ULL)
        return 0u;
    return (COLORREF)(v & 0x00FFFFFFULL);
}

static int gdi32_brush_is_null(HBRUSH br)
{
    int is_null = 0;
    if (gdi32_stock_brush_info((unsigned long long)br, g_dc_brush_color, (COLORREF*)0, &is_null))
        return is_null;
    return 0;
}

/* Call SYS_GDI_FILL_RECT / SYS_GDI_RECTANGLE. Six args: hwnd, x,
 * y, w, h, colour. r8 / r9 via register vars. */
static BOOL gdi32_rect_core(unsigned num, HANDLE hwnd, INT x, INT y, INT w, INT h, COLORREF colour)
{
    if (g_rop2 == GDI32_R2_NOP)
        return 1;
    colour = gdi32_rop2_colour(colour);
    register long long r10_w asm("r10") = (long long)w;
    register long long r8_h asm("r8") = (long long)h;
    register long long r9_c asm("r9") = (long long)(unsigned long long)colour;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)num), "D"((long long)(unsigned long long)hwnd), "S"((long long)x),
                       "d"((long long)y), "r"(r10_w), "r"(r8_h), "r"(r9_c)
                     : "memory");
    return rv ? 1 : 0;
}

static BOOL gdi32_text_core(HANDLE hwnd, INT x, INT y, const char* text, UINT len, COLORREF colour)
{
    register long long r10_t asm("r10") = (long long)(unsigned long long)text;
    register long long r8_l asm("r8") = (long long)len;
    register long long r9_c asm("r9") = (long long)(unsigned long long)colour;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_GDI_TEXT_OUT), "D"((long long)(unsigned long long)hwnd), "S"((long long)x),
                       "d"((long long)y), "r"(r10_t), "r"(r8_l), "r"(r9_c)
                     : "memory");
    return rv ? 1 : 0;
}

/* --- Clipped draw helpers -----------------------------------------
 *
 * The kernel draw paths carry no clip region, so the DC clip is
 * enforced here by decomposing each primitive against the clip's
 * rect list before it reaches the kernel. Thread affinity: same as
 * the DC (one thread draws on a DC at a time). No allocation. */
#define GDI_FONT_CELL_PX 8

/* Fill [l,t,r,b) through the DC clip: one kernel fill per surviving
 * clip piece, which is exact. A fully clipped fill succeeds at
 * drawing nothing. */
static BOOL gdi32_fill_clipped(HDC dc, HANDLE hwnd, INT l, INT t, INT r, INT b, COLORREF col)
{
    int n = 0;
    const GdiRgnRect* cr = gdi32_clip_rects(dc, &n);
    if (n < 0)
        return gdi32_rect_core(SYS_GDI_FILL_RECT, hwnd, l, t, r - l, b - t, col) ? 1 : 0;
    for (int i = 0; i < n; ++i)
    {
        const INT pl = l > cr[i].left ? l : cr[i].left;
        const INT pt = t > cr[i].top ? t : cr[i].top;
        const INT pr = r < cr[i].right ? r : cr[i].right;
        const INT pb = b < cr[i].bottom ? b : cr[i].bottom;
        if (pr > pl && pb > pt)
            (void)gdi32_rect_core(SYS_GDI_FILL_RECT, hwnd, pl, pt, pr - pl, pb - pt, col);
    }
    return 1;
}

/* 1-pixel rectangle outline through the DC clip. Unclipped or wholly
 * visible: the kernel's Rectangle primitive. Partially visible: the
 * four edges are 1-pixel-thick rects, so each goes through the exact
 * fill decomposition and no pixel lands outside the clip. */
static BOOL gdi32_outline_clipped(HDC dc, HANDLE hwnd, INT l, INT t, INT w, INT h, COLORREF col)
{
    int n = 0;
    const GdiRgnRect* cr = gdi32_clip_rects(dc, &n);
    if (n >= 0)
    {
        GdiRgnRect edges[4];
        const int ne = gdi32_outline_edges(l, t, w, h, edges);
        if (ne == 0)
            return 1;
        GdiRgnRect q;
        q.left = l;
        q.top = t;
        q.right = edges[0].right;
        q.bottom = (ne > 1) ? edges[1].bottom : edges[0].bottom;
        if (!GdiRgnRectIn(cr, n, &q))
            return 1;
        if (!gdi32_rl_covers(cr, n, &q))
        {
            for (int i = 0; i < ne; ++i)
                (void)gdi32_fill_clipped(dc, hwnd, edges[i].left, edges[i].top, edges[i].right, edges[i].bottom, col);
            return 1;
        }
    }
    return gdi32_rect_core(SYS_GDI_RECTANGLE, hwnd, l, t, w, h, col) ? 1 : 0;
}

/* One line of 8x8-cell text through the DC clip, clipped per glyph:
 * each maximal run of cells with a visible pixel becomes one kernel
 * text primitive at that run's own origin; cells wholly outside the
 * clip are never sent.
 * GAP: a glyph cell that STRADDLES a clip edge is drawn whole. The
 * glyph bitmaps live in the kernel (no user-side copy, no glyph
 * query syscall) and the compositor display list has no clip
 * channel, so a per-pixel cut cannot be made from user mode. */
static BOOL gdi32_text_clipped(HDC dc, HANDLE hwnd, INT x, INT y, const char* text, UINT len)
{
    int n = 0;
    const GdiRgnRect* cr = gdi32_clip_rects(dc, &n);
    if (n < 0)
        return gdi32_text_core(hwnd, x, y, text, len, 0);
    if (len > 0x7FFFFFFFu)
        len = 0x7FFFFFFFu;
    BOOL rv = 1;
    int pos = 0;
    int start = 0;
    int run = 0;
    while (gdi32_text_next_run(cr, n, x, y, (int)len, GDI_FONT_CELL_PX, &pos, &start, &run))
    {
        if (!gdi32_text_core(hwnd, x + start * GDI_FONT_CELL_PX, y, text + start, (UINT)run, 0))
            rv = 0;
    }
    return rv; /* nothing visible == succeeded at drawing nothing */
}

/* --- Draw calls --- */
/* BitBlt — copy a `w x h` block from `src` at (sx,sy) to `dst`
 * at (x,y). The kernel (`DoGdiBitBltDC`) requires the source to
 * be a memory DC with a selected compatible bitmap; the
 * destination can be a memory DC or a window-tagged HDC. The
 * 9-arg form is packed into a contiguous struct on the user
 * stack — Win64 calling convention only passes the first four
 * args in registers, so this is the only sane way to keep all
 * nine on a single syscall.
 *
 * Returns 1 on success, 0 if either DC isn't a kernel-managed
 * memory DC, dimensions are invalid, or the copy is rejected
 * (e.g. source rect out of bitmap bounds, dest blit-pool
 * exceeded). ROP is currently ignored beyond SRCCOPY semantics
 * — every blit is a tight memcpy in BGRA order. */
__declspec(dllexport) BOOL BitBlt(HDC dst, INT x, INT y, INT w, INT h, HDC src, INT sx, INT sy, DWORD rop)
{
    if (w <= 0 || h <= 0)
        return 0;
    /* A DIB section's pixels are written by the caller with no GDI
     * call in between, so this blit is the first point at which the
     * kernel surface can be brought up to date. */
    gdi32_flush_dibsections();
    /* Pack 9 args contiguous on the stack — must match the
     * kernel's `BitBltArgs` struct in
     * `kernel/subsystems/win32/gdi_objects.cpp` (9 x u64). */
    unsigned long long args[9];
    args[0] = gdi32_kernel_dc(dst);
    args[5] = gdi32_kernel_dc(src);
    args[8] = (unsigned long long)rop;
    /* Destination clip: a 1:1 blit decomposes exactly -- one kernel
     * blit per clip piece, with the source origin shifted by the same
     * amount as the destination. */
    int nclip = 0;
    const GdiRgnRect* cr = gdi32_clip_rects(dst, &nclip);
    if (nclip >= 0)
    {
        const long long r64 = (long long)x + (long long)w;
        const long long b64 = (long long)y + (long long)h;
        BOOL ok = 1;
        for (int i = 0; i < nclip; ++i)
        {
            const long long pl = x > cr[i].left ? x : cr[i].left;
            const long long pt = y > cr[i].top ? y : cr[i].top;
            const long long pr = r64 < cr[i].right ? r64 : cr[i].right;
            const long long pb = b64 < cr[i].bottom ? b64 : cr[i].bottom;
            if (pr <= pl || pb <= pt)
                continue;
            args[1] = (unsigned long long)(unsigned int)(INT)pl;
            args[2] = (unsigned long long)(unsigned int)(INT)pt;
            args[3] = (unsigned long long)(unsigned int)(INT)(pr - pl);
            args[4] = (unsigned long long)(unsigned int)(INT)(pb - pt);
            args[6] = (unsigned long long)(unsigned int)(INT)((long long)sx + (pl - (long long)x));
            args[7] = (unsigned long long)(unsigned int)(INT)((long long)sy + (pt - (long long)y));
            if (!gdi32_syscall1(SYS_GDI_BITBLT_DC, (long long)(unsigned long long)args))
                ok = 0;
        }
        return ok; /* fully clipped out == succeeded at drawing nothing */
    }
    args[1] = (unsigned long long)(unsigned int)x;
    args[2] = (unsigned long long)(unsigned int)y;
    args[3] = (unsigned long long)(unsigned int)w;
    args[4] = (unsigned long long)(unsigned int)h;
    args[6] = (unsigned long long)(unsigned int)sx;
    args[7] = (unsigned long long)(unsigned int)sy;
    return gdi32_syscall1(SYS_GDI_BITBLT_DC, (long long)(unsigned long long)args) ? 1 : 0;
}
/* StretchBlt — as BitBlt, with independent source and destination
 * extents. The kernel has implemented this since SYS_GDI_STRETCH_BLT_DC
 * landed; this stub used to return success without calling it, so a
 * caller saw "it worked" and no pixels. Same 11-slot packed-argument
 * shape as the kernel's `StretchBltArgs`. */
__declspec(dllexport) BOOL StretchBlt(HDC dst, INT x, INT y, INT w, INT h, HDC src, INT sx, INT sy, INT sw, INT sh,
                                      DWORD rop)
{
    unsigned long long args[11];
    if (w <= 0 || h <= 0 || sw <= 0 || sh <= 0)
        return 0;
    gdi32_flush_dibsections();
    args[0] = gdi32_kernel_dc(dst);
    args[1] = (unsigned long long)(unsigned int)x;
    args[2] = (unsigned long long)(unsigned int)y;
    args[3] = (unsigned long long)(unsigned int)w;
    args[4] = (unsigned long long)(unsigned int)h;
    args[5] = gdi32_kernel_dc(src);
    args[6] = (unsigned long long)(unsigned int)sx;
    args[7] = (unsigned long long)(unsigned int)sy;
    args[8] = (unsigned long long)(unsigned int)sw;
    args[9] = (unsigned long long)(unsigned int)sh;
    args[10] = (unsigned long long)rop;
    return gdi32_syscall1(SYS_GDI_STRETCH_BLT_DC, (long long)(unsigned long long)args) ? 1 : 0;
}

/* DrawText — trivial one-line implementation: treats the rect's
 * top-left as the anchor and paints the (NUL-terminated or `len`-
 * bounded) text with the DC's HWND. Ignores alignment flags for
 * v0; callers that want centered text will see left-aligned. */
static unsigned gdi32_strnlen(const char* s, INT len)
{
    unsigned n = 0;
    if (!s)
        return 0;
    while ((len < 0 || (INT)n < len) && s[n] != 0 && n < 4096)
        ++n;
    return n;
}
__declspec(dllexport) INT DrawTextA(HDC dc, const char* text, INT len, void* r, UINT fmt)
{
    (void)fmt;
    if (!r || !text)
        return 0;
    HANDLE hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
        return 0;
    RECT* rc = (RECT*)r;
    unsigned n = gdi32_strnlen(text, len);
    /* Default text colour is black — real GDI uses the DC's
     * stored text colour; v0 ignores SetTextColor. The DC clip is
     * applied per glyph cell (see gdi32_text_clipped). */
    (void)gdi32_text_clipped(dc, hwnd, rc->left, rc->top, text, n);
    return 8; /* "glyph height" best-effort — callers use this as a row height */
}
__declspec(dllexport) INT DrawTextW(HDC dc, const wchar_t16* text, INT len, void* r, UINT fmt)
{
    if (!r || !text)
        return 0;
    /* GAP: the DC clip is whole-rect reject only here. The kernel lays
     * this text out (DT_CENTER / DT_VCENTER / DT_RIGHT) and paints it
     * in one SYS_GDI_DRAW_TEXT_W call, so the glyph positions are not
     * known on the user side and the syscall takes no clip; a
     * partially clipped rect draws its text unclipped. */
    {
        const RECT* rc = (const RECT*)r;
        if (!gdi32_clip_rect_visible(dc, rc->left, rc->top, rc->right, rc->bottom))
            return 8; /* nominal row height — nothing drawn */
    }
    /* The kernel handler accepts the HDC directly (memDC tag or
     * window-DC raw handle), copies in `rdx` wchar_ts, downcodes
     * non-ASCII to '?', and applies DT_CENTER / DT_VCENTER /
     * DT_RIGHT / DT_LEFT / DT_TOP / DT_SINGLELINE. Returns the
     * drawn-text pixel height in eax. */
    register long long r10_r asm("r10") = (long long)(unsigned long long)r;
    register long long r8_f asm("r8") = (long long)fmt;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_GDI_DRAW_TEXT_W), "D"((long long)gdi32_kernel_dc(dc)),
                       "S"((long long)(unsigned long long)text), "d"((long long)len), "r"(r10_r), "r"(r8_f)
                     : "memory");
    return (INT)(rv > 0 ? rv : 0);
}

/* ExtTextOut clip-rect helper. The caller passes a RECT* (4 LONG:
 * left/top/right/bottom) and a flag bitmask. v0 honours ETO_CLIPPED
 * by trimming the (text, x) pair to the visible columns of the rect
 * — kernel-side text drawing has no clip path, so the dispatch in
 * user mode is the actual clip.
 *
 * Returns 1 if there's still text to draw after clipping, 0 if the
 * rect rejected the entire bbox (caller treats that as a successful
 * no-op). On entry *out_x / *out_text / *out_len are the unclipped
 * starting position; on success they're rewritten in place. v0 uses
 * the kernel font's 8x8 cell — see GetTextExtentPoint32A/W which
 * also assumes 8px cells. */
#define ETO_OPAQUE 0x0002u
#define ETO_CLIPPED 0x0004u

static int gdi32_eto_clip(UINT opts, const void* rect, INT* out_x, INT* y_in, const char** out_text, UINT* out_len)
{
    if (!(opts & ETO_CLIPPED) || !rect)
        return 1;
    const long* r = (const long*)rect;
    const long left = r[0], top = r[1], right = r[2], bottom = r[3];
    /* Bail entirely if the rect is empty / inverted. */
    if (right <= left || bottom <= top)
        return 0;
    /* Vertical reject: text line is one cell tall starting at y. */
    if (*y_in >= bottom || *y_in + GDI_FONT_CELL_PX <= top)
        return 0;
    /* Horizontal: clip leading chars whose right edge falls left of
     * the rect, then trailing chars whose left edge falls past the
     * rect. Both translate to (x, text_offset, len) updates. */
    INT x = *out_x;
    UINT len = *out_len;
    const char* text = *out_text;
    if (x < left)
    {
        const long skip_px = left - x;
        const UINT skip = (UINT)((skip_px + GDI_FONT_CELL_PX - 1) / GDI_FONT_CELL_PX);
        if (skip >= len)
            return 0;
        text += skip;
        len -= skip;
        x += (INT)skip * GDI_FONT_CELL_PX;
    }
    if (x >= right)
        return 0;
    const long room_px = right - x;
    const UINT room_chars = (UINT)(room_px / GDI_FONT_CELL_PX);
    if (room_chars == 0)
        return 0;
    if (len > room_chars)
        len = room_chars;
    *out_x = x;
    *out_text = text;
    *out_len = len;
    return 1;
}

__declspec(dllexport) BOOL ExtTextOutA(HDC dc, INT x, INT y, UINT opts, const void* r, const char* text, UINT len,
                                       const INT* dx)
{
    (void)dx;
    HANDLE hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
        return 0;
    /* If the clip rejects the entire string the call still returns
     * TRUE — the contract is "succeeded at drawing nothing", not
     * "failed". */
    if (!gdi32_eto_clip(opts, r, &x, &y, &text, &len))
        return 1;
    return gdi32_text_clipped(dc, hwnd, x, y, text, len);
}
__declspec(dllexport) BOOL ExtTextOutW(HDC dc, INT x, INT y, UINT opts, const void* r, const wchar_t16* text, UINT len,
                                       const INT* dx)
{
    (void)dx;
    HANDLE hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd || !text)
        return 0;
    /* Best-effort UTF-16 → ASCII flatten into a 256-char buffer.
     * Long strings are truncated; non-ASCII becomes '?'. */
    char buf[256];
    unsigned n = 0;
    unsigned cap = sizeof(buf) - 1;
    unsigned limit = (len == 0xFFFFFFFFu) ? cap : (len < cap ? len : cap);
    for (; n < limit && text[n] != 0; ++n)
    {
        wchar_t16 c = text[n];
        buf[n] = (c > 0 && c < 0x7F) ? (char)c : '?';
    }
    buf[n] = 0;
    const char* clipped_text = buf;
    UINT clipped_len = n;
    if (!gdi32_eto_clip(opts, r, &x, &y, &clipped_text, &clipped_len))
        return 1;
    return gdi32_text_clipped(dc, hwnd, x, y, clipped_text, clipped_len);
}
__declspec(dllexport) BOOL TextOutA(HDC dc, INT x, INT y, const char* text, INT len)
{
    HANDLE hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
        return 0;
    unsigned n = gdi32_strnlen(text, len);
    return gdi32_text_clipped(dc, hwnd, x, y, text, n);
}
__declspec(dllexport) BOOL TextOutW(HDC dc, INT x, INT y, const wchar_t16* text, INT len)
{
    HANDLE hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd || !text)
        return 0;
    char buf[256];
    unsigned cap = sizeof(buf) - 1;
    unsigned limit = (len < 0) ? cap : ((unsigned)len < cap ? (unsigned)len : cap);
    unsigned n = 0;
    for (; n < limit && text[n] != 0; ++n)
    {
        wchar_t16 c = text[n];
        buf[n] = (c > 0 && c < 0x7F) ? (char)c : '?';
    }
    buf[n] = 0;
    return gdi32_text_clipped(dc, hwnd, x, y, buf, n);
}
__declspec(dllexport) INT FillRect(HDC dc, const void* r, HBRUSH br)
{
    HANDLE hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd || !r)
        return 0;
    const RECT* rc = (const RECT*)r;
    INT w = rc->right - rc->left;
    INT h = rc->bottom - rc->top;
    if (w <= 0 || h <= 0)
        return 1;
    if (gdi32_brush_is_null(br))
        return 1;
    COLORREF col = gdi32_brush_colour(br);
    /* Clip enforcement: a fill decomposes exactly — one kernel fill
     * per surviving clip piece; fully clipped out == succeeded at
     * drawing nothing. */
    return gdi32_fill_clipped(dc, hwnd, rc->left, rc->top, rc->right, rc->bottom, col);
}
__declspec(dllexport) INT FrameRect(HDC dc, const void* r, HBRUSH br)
{
    HANDLE hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd || !r)
        return 0;
    const RECT* rc = (const RECT*)r;
    INT w = rc->right - rc->left;
    INT h = rc->bottom - rc->top;
    if (w <= 0 || h <= 0)
        return 1;
    if (gdi32_brush_is_null(br))
        return 1;
    COLORREF col = gdi32_brush_colour(br);
    /* A partially clipped frame draws exactly its visible edge pixels. */
    return gdi32_outline_clipped(dc, hwnd, rc->left, rc->top, w, h, col);
}
/* DC current-point state. Real GDI stores (x, y) per DC; v1
 * uses a single module-global — good enough when programs only
 * paint on one DC at a time. Concurrent DCs share the cursor;
 * documented limitation. */
static INT g_cur_x = 0;
static INT g_cur_y = 0;

typedef struct
{
    INT x;
    INT y;
} POINT;

static BOOL gdi32_line_core(HANDLE hwnd, INT x0, INT y0, INT x1, INT y1, COLORREF col)
{
    if (g_rop2 == GDI32_R2_NOP)
        return 1;
    col = gdi32_rop2_colour(col);
    register long long r10_x1 asm("r10") = (long long)x1;
    register long long r8_y1 asm("r8") = (long long)y1;
    register long long r9_c asm("r9") = (long long)(unsigned long long)col;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_GDI_LINE), "D"((long long)(unsigned long long)hwnd), "S"((long long)x0),
                       "d"((long long)y0), "r"(r10_x1), "r"(r8_y1), "r"(r9_c)
                     : "memory");
    return rv ? 1 : 0;
}

/* Line segment through the DC clip: one kernel line per clip rect the
 * segment crosses, each restarted from endpoints clipped onto the
 * ideal line. Nothing is drawn outside the clip, and axis-aligned
 * segments reproduce the unclipped pixels exactly.
 * GAP: a clipped DIAGONAL sub-segment is re-rasterised from its
 * clipped endpoints, so its pixels can sit up to one pixel off the
 * unclipped line's. Matching them needs the Bresenham error term at
 * the clip entry, which the kernel line primitive does not accept. */
static BOOL gdi32_line_clipped(HDC dc, HANDLE hwnd, INT x0, INT y0, INT x1, INT y1, COLORREF col)
{
    int n = 0;
    const GdiRgnRect* cr = gdi32_clip_rects(dc, &n);
    if (n < 0)
        return gdi32_line_core(hwnd, x0, y0, x1, y1, col);
    BOOL rv = 1;
    for (int i = 0; i < n; ++i)
    {
        int cx0, cy0, cx1, cy1;
        if (!gdi32_clip_segment(x0, y0, x1, y1, &cr[i], &cx0, &cy0, &cx1, &cy1))
            continue;
        if (!gdi32_line_core(hwnd, cx0, cy0, cx1, cy1, col))
            rv = 0;
    }
    return rv; /* fully clipped out == succeeded at drawing nothing */
}

/* --- Path bookkeeping (BeginPath / EndPath / Stroke / Fill / CloseFigure) ---
 *
 * Real GDI keeps a "path bracket" per DC: between BeginPath and
 * EndPath every drawing primitive that would have painted instead
 * appends to the DC's current path. After EndPath the path is
 * "closed for recording" and FlattenPath / WidenPath / StrokePath /
 * FillPath / PathToRegion transform or replay it.
 *
 * The DLL is freestanding (no malloc), so the path lives in a pool
 * of slots keyed by HDC: GDI_PATH_SLOTS static slots, plus further
 * slots taken one at a time from the module heap when more DCs
 * than that hold a path at once (kept and reused, never returned).
 * BeginPath fails only if that allocation fails. A DC's slot is
 * released when its path is consumed or aborted, and by ReleaseDC /
 * DeleteDC, so an abandoned bracket cannot pin a slot.
 *
 * Each slot stores a flat point list with per-point Win32 types
 * (PT_MOVETO / PT_LINETO / PT_BEZIERTO, plus PT_CLOSEFIGURE on the
 * last point of a closed subpath) alongside cached per-subpath start
 * indices for scanline filling. Pure curve flattening, arc-to-Bezier
 * conversion, and stroke-ribbon widening live in gdi32_path_geom.h.
 *
 * GAP: a path holds at most GDI_PATH_MAX_PTS points and
 * GDI_PATH_MAX_SUBPATHS subpaths (real GDI paths are unbounded).
 * Every recording / flatten / widen call that would exceed either
 * fails (returns FALSE) and leaves the recorded path intact; nothing
 * is silently truncated. Lifting it means growable point storage
 * threaded through the fixed-capacity flatten / widen / scan-fill
 * helpers in gdi32_path_geom.h and gdi32_fill.h.
 */
#include "gdi32_path_geom.h"

#define GDI_PATH_SLOTS 4
#define GDI_PATH_MAX_PTS 512
#define GDI_PATH_MAX_SUBPATHS 32

typedef struct
{
    HDC dc;         /* owning DC; 0 == free slot */
    BOOL recording; /* inside BeginPath..EndPath */
    BOOL closed;    /* EndPath seen — ready for Stroke/Fill/Flatten/Widen */
    INT pt_count;   /* points recorded */
    INT sub_count;  /* subpaths recorded */
    INT pts_x[GDI_PATH_MAX_PTS];
    INT pts_y[GDI_PATH_MAX_PTS];
    unsigned char pt_type[GDI_PATH_MAX_PTS];
    INT sub_start[GDI_PATH_MAX_SUBPATHS]; /* index into pts_* of each subpath start */
    BOOL sub_closed[GDI_PATH_MAX_SUBPATHS];
} GdiPath;

/* Overflow slot: one module-heap block each, linked newest-first.
 * Owned by the module for the life of the process. */
typedef struct GdiPathExt
{
    struct GdiPathExt* next;
    GdiPath path;
} GdiPathExt;

static GdiPath g_paths[GDI_PATH_SLOTS];
static GdiPathExt* g_path_ext;

/* Slot owned by `dc`; with dc == 0, any free slot. */
static GdiPath* gdi32_path_find(HDC dc)
{
    for (int i = 0; i < GDI_PATH_SLOTS; ++i)
    {
        if (g_paths[i].dc == dc)
            return &g_paths[i];
    }
    for (GdiPathExt* e = g_path_ext; e; e = e->next)
    {
        if (e->path.dc == dc)
            return &e->path;
    }
    return (GdiPath*)0;
}

/* The slot `dc` already owns, else a free one, else a freshly
 * allocated one. NULL only when the module heap is exhausted.
 * The returned slot is not yet marked as owned by `dc`. */
static GdiPath* gdi32_path_acquire(HDC dc)
{
    GdiPath* p = gdi32_path_find(dc);
    if (!p)
        p = gdi32_path_find((HDC)0);
    if (!p)
    {
        GdiPathExt* e = (GdiPathExt*)gdi32_rl_mem_alloc(sizeof(GdiPathExt));
        if (!e)
            return (GdiPath*)0;
        e->path.dc = (HDC)0;
        e->path.recording = 0;
        e->path.closed = 0;
        e->path.pt_count = 0;
        e->path.sub_count = 0;
        e->next = g_path_ext;
        g_path_ext = e;
        p = &e->path;
    }
    return p;
}

/* Return the path slot actively recording for `dc`, or NULL if the
 * DC has no open path bracket. */
static GdiPath* gdi32_path_recording(HDC dc)
{
    GdiPath* p = gdi32_path_find(dc);
    if (p && p->recording)
        return p;
    return (GdiPath*)0;
}

/* Open a subpath at (x, y). Returns 0 with the path untouched when
 * the subpath or point capacity is exhausted. */
static BOOL gdi32_path_open_subpath(GdiPath* p, INT x, INT y)
{
    if (p->sub_count >= GDI_PATH_MAX_SUBPATHS || p->pt_count >= GDI_PATH_MAX_PTS)
        return 0;
    p->sub_start[p->sub_count] = p->pt_count;
    p->sub_closed[p->sub_count] = 0;
    ++p->sub_count;
    p->pts_x[p->pt_count] = x;
    p->pts_y[p->pt_count] = y;
    p->pt_type[p->pt_count] = (unsigned char)GDI_PT_MOVETO;
    ++p->pt_count;
    return 1;
}

/* Append a point. Returns 0 with the path untouched when full. */
static BOOL gdi32_path_add_point_typed(GdiPath* p, INT x, INT y, unsigned char type)
{
    /* A LineTo/Bezier before any MoveTo opens an implicit subpath;
     * otherwise extend the current subpath with the requested type. */
    if (p->sub_count == 0)
        return gdi32_path_open_subpath(p, x, y);
    if (p->pt_count >= GDI_PATH_MAX_PTS)
        return 0;
    p->pts_x[p->pt_count] = x;
    p->pts_y[p->pt_count] = y;
    p->pt_type[p->pt_count] = type;
    ++p->pt_count;
    return 1;
}

static BOOL gdi32_path_add_point(GdiPath* p, INT x, INT y)
{
    return gdi32_path_add_point_typed(p, x, y, (unsigned char)GDI_PT_LINETO);
}

/* Reconstruct sub_start[] and sub_closed[] from pt_type[0..pt_count-1].
 * Keeps subpath metadata strictly in sync after FlattenPath / WidenPath. */
static void gdi32_path_rebuild_subpaths(GdiPath* p)
{
    p->sub_count = 0;
    for (INT i = 0; i < p->pt_count; ++i)
    {
        const unsigned char base = GdiPtBaseType(p->pt_type[i]);
        if ((base == GDI_PT_MOVETO || p->sub_count == 0) && p->sub_count < GDI_PATH_MAX_SUBPATHS)
        {
            p->sub_start[p->sub_count] = i;
            p->sub_closed[p->sub_count] = 0;
            ++p->sub_count;
        }
        if ((p->pt_type[i] & GDI_PT_CLOSEFIGURE) && p->sub_count > 0)
            p->sub_closed[p->sub_count - 1] = 1;
    }
}

static int gdi32_path_has_curves(const GdiPath* p)
{
    for (INT i = 0; i < p->pt_count; ++i)
    {
        if (GdiPtBaseType(p->pt_type[i]) == GDI_PT_BEZIERTO)
            return 1;
    }
    return 0;
}

/* Flatten any PT_BEZIERTO curves in `p` in place using static scratch
 * buffers (kept out of the stack frame so __chkstk is never emitted).
 * Fails closed without modifying `p` if flattening overflows capacity. */
static BOOL gdi32_path_flatten_in_place(GdiPath* p)
{
    static INT s_flat_x[GDI_PATH_MAX_PTS];
    static INT s_flat_y[GDI_PATH_MAX_PTS];
    static unsigned char s_flat_t[GDI_PATH_MAX_PTS];
    if (!gdi32_path_has_curves(p))
        return 1;
    INT new_count = 0;
    if (!GdiPathFlatten(p->pts_x, p->pts_y, p->pt_type, p->pt_count, GDI_BEZIER_DEFAULT_TOL_Q8, s_flat_x, s_flat_y,
                        s_flat_t, GDI_PATH_MAX_PTS, &new_count))
        return 0;
    for (INT i = 0; i < new_count; ++i)
    {
        p->pts_x[i] = s_flat_x[i];
        p->pts_y[i] = s_flat_y[i];
        p->pt_type[i] = s_flat_t[i];
    }
    p->pt_count = new_count;
    gdi32_path_rebuild_subpaths(p);
    return 1;
}

__declspec(dllexport) BOOL MoveToEx(HDC dc, INT x, INT y, void* prev)
{
    if (prev)
    {
        POINT* p = (POINT*)prev;
        p->x = g_cur_x;
        p->y = g_cur_y;
    }
    g_cur_x = x;
    g_cur_y = y;
    /* Inside a path bracket a MoveTo opens a new subpath; a path at
     * capacity fails the call rather than dropping the figure. */
    GdiPath* path = gdi32_path_recording(dc);
    if (path && !gdi32_path_open_subpath(path, x, y))
        return 0;
    return 1;
}
__declspec(dllexport) BOOL LineTo(HDC dc, INT x, INT y)
{
    /* Inside a path bracket the segment is recorded, not drawn. */
    GdiPath* path = gdi32_path_recording(dc);
    if (path)
    {
        /* Fail closed (path and current position untouched) when the
         * implicit MoveTo plus this point would not fit. */
        const INT need_open = (path->sub_count == 0) ? 1 : 0;
        if (path->pt_count + need_open + 1 > GDI_PATH_MAX_PTS)
            return 0;
        if (need_open)
            (void)gdi32_path_open_subpath(path, g_cur_x, g_cur_y);
        (void)gdi32_path_add_point(path, x, y);
        g_cur_x = x;
        g_cur_y = y;
        return 1;
    }
    HANDLE hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
        return 0;
    /* Clip: only the part of the segment inside the DC clip is drawn
     * (see gdi32_line_clipped); the current position still advances. */
    const BOOL rv = gdi32_line_clipped(dc, hwnd, g_cur_x, g_cur_y, x, y, 0);
    g_cur_x = x;
    g_cur_y = y;
    return rv;
}
__declspec(dllexport) BOOL Polyline(HDC dc, const void* pts, INT n)
{
    if (!pts || n < 2)
        return 0;
    const POINT* p = (const POINT*)pts;
    /* Inside a path bracket the run becomes one open subpath. Fail
     * closed (path untouched) when the whole run would not fit. */
    GdiPath* path = gdi32_path_recording(dc);
    if (path)
    {
        if (path->sub_count >= GDI_PATH_MAX_SUBPATHS || n > GDI_PATH_MAX_PTS - path->pt_count)
            return 0;
        (void)gdi32_path_open_subpath(path, p[0].x, p[0].y);
        for (INT i = 1; i < n; ++i)
            (void)gdi32_path_add_point(path, p[i].x, p[i].y);
        g_cur_x = p[n - 1].x;
        g_cur_y = p[n - 1].y;
        return 1;
    }
    HANDLE hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
        return 0;
    /* Clip: each segment draws only its part inside the DC clip. */
    for (INT i = 0; i + 1 < n; ++i)
        (void)gdi32_line_clipped(dc, hwnd, p[i].x, p[i].y, p[i + 1].x, p[i + 1].y, 0);
    return 1;
}
__declspec(dllexport) BOOL Polygon(HDC dc, const void* pts, INT n)
{
    if (!pts || n < 2)
        return 0;
    const POINT* p = (const POINT*)pts;
    /* Inside a path bracket the polygon becomes one closed subpath.
     * Fail closed (path untouched) when it would not fit. */
    GdiPath* path = gdi32_path_recording(dc);
    if (path)
    {
        if (path->sub_count >= GDI_PATH_MAX_SUBPATHS || n > GDI_PATH_MAX_PTS - path->pt_count)
            return 0;
        (void)gdi32_path_open_subpath(path, p[0].x, p[0].y);
        for (INT i = 1; i < n; ++i)
            (void)gdi32_path_add_point(path, p[i].x, p[i].y);
        if (path->sub_count > 0)
        {
            path->sub_closed[path->sub_count - 1] = 1;
            if (path->pt_count > 0)
                path->pt_type[path->pt_count - 1] |= (unsigned char)GDI_PT_CLOSEFIGURE;
        }
        return 1;
    }
    HANDLE hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
        return 0;
    Polyline(dc, pts, n);
    /* Closing edge gets the same per-segment clip. */
    (void)gdi32_line_clipped(dc, hwnd, p[n - 1].x, p[n - 1].y, p[0].x, p[0].y, 0);
    return 1;
}
/* Win32 Rectangle paints a bordered outline + fills the interior
 * with the currently-selected brush. v0 has no selected-object
 * tracking, so the fill is black and the outline is black. */
__declspec(dllexport) BOOL Rectangle(HDC dc, INT l, INT t, INT r, INT b)
{
    HANDLE hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
        return 0;
    INT w = r - l;
    INT h = b - t;
    if (w <= 0 || h <= 0)
        return 1;
    /* A partially clipped rectangle draws exactly its visible edge pixels. */
    return gdi32_outline_clipped(dc, hwnd, l, t, w, h, 0);
}

static BOOL gdi32_ellipse_clipped(HDC dc, HANDLE hwnd, INT l, INT t, INT w, INT h);

__declspec(dllexport) BOOL Ellipse(HDC dc, INT l, INT t, INT r, INT b)
{
    HANDLE hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
        return 0;
    INT w = r - l;
    INT h = b - t;
    if (w <= 0 || h <= 0)
        return 1;
    return gdi32_ellipse_clipped(dc, hwnd, l, t, w, h);
}

static void gdi32_draw_clipped_line(HDC dc, HANDLE hwnd, INT x0, INT y0, INT x1, INT y1)
{
    (void)gdi32_line_clipped(dc, hwnd, x0, y0, x1, y1, 0);
}

/* Helper: stroke one cubic Bezier segment directly onto a window DC by
 * flattening it into a small static buffer (no stack pressure). */
static void gdi32_stroke_cubic_direct(HDC dc, HANDLE hwnd, INT x0, INT y0, INT x1, INT y1, INT x2, INT y2, INT x3,
                                      INT y3)
{
    static INT s_cb_x[65];
    static INT s_cb_y[65];
    static unsigned char s_cb_t[65];
    INT cnt = 0;
    if (!GdiFlattenCubic(x0, y0, x1, y1, x2, y2, x3, y3, 0, GDI_BEZIER_DEFAULT_TOL_Q8, s_cb_x, s_cb_y, s_cb_t, 65,
                         &cnt))
        return;
    INT px = x0;
    INT py = y0;
    for (INT i = 0; i < cnt; ++i)
    {
        gdi32_draw_clipped_line(dc, hwnd, px, py, s_cb_x[i], s_cb_y[i]);
        px = s_cb_x[i];
        py = s_cb_y[i];
    }
}

/* 1-pixel ellipse outline through the DC clip.
 *
 * The kernel's Ellipse primitive rasterises a midpoint ellipse of
 * radii (w/2, h/2) centred on (l + w/2, t + h/2), i.e. over columns
 * l .. l + 2*(w/2) and rows t .. t + 2*(h/2) inclusive (a single
 * pixel at (l, t) when w < 2 or h < 2). Unclipped, or with that
 * whole extent inside the clip, the primitive is used as-is.
 *
 * Partially visible: the kernel cannot clip the primitive, so the
 * same ellipse is stroked as four cubic Beziers flattened to line
 * segments, each cut to the clip by gdi32_line_clipped. Nothing is
 * drawn outside the clip.
 * GAP: that partially clipped outline is a polyline within about one
 * pixel of the kernel's midpoint raster, not pixel-identical to it.
 * Pixel identity needs a clip channel on the kernel primitive (or
 * its raster emitted run by run, which overruns the compositor's
 * 64-entry per-window display list for any sizeable ellipse). */
static BOOL gdi32_ellipse_clipped(HDC dc, HANDLE hwnd, INT l, INT t, INT w, INT h)
{
    int n = 0;
    const GdiRgnRect* cr = gdi32_clip_rects(dc, &n);
    if (n < 0)
        return gdi32_rect_core(SYS_GDI_ELLIPSE, hwnd, l, t, w, h, 0);
    if (w < 2 || h < 2)
    {
        if (!GdiRgnPtIn(cr, n, l, t))
            return 1;
        return gdi32_rect_core(SYS_GDI_ELLIPSE, hwnd, l, t, w, h, 0);
    }
    const long long r64 = (long long)l + 2LL * (long long)(w / 2);
    const long long b64 = (long long)t + 2LL * (long long)(h / 2);
    if (r64 >= 2147483647LL || b64 >= 2147483647LL)
        return 0;
    GdiRgnRect q;
    q.left = l;
    q.top = t;
    q.right = (INT)r64 + 1;
    q.bottom = (INT)b64 + 1;
    if (!GdiRgnRectIn(cr, n, &q))
        return 1; /* wholly clipped out */
    if (gdi32_rl_covers(cr, n, &q))
        return gdi32_rect_core(SYS_GDI_ELLIPSE, hwnd, l, t, w, h, 0);
    /* Coincident start / end rays select the full ellipse. */
    INT ax[13];
    INT ay[13];
    const INT sx = (INT)r64;
    const INT sy = t + h / 2;
    const INT cnt = GdiArcToBeziers(l, t, (INT)r64, (INT)b64, sx, sy, sx, sy, 0, ax, ay, 13);
    if (cnt < 4)
        return 0; /* coordinates beyond the path-geometry range */
    for (INT i = 1; i + 2 < cnt; i += 3)
        gdi32_stroke_cubic_direct(dc, hwnd, ax[i - 1], ay[i - 1], ax[i], ay[i], ax[i + 1], ay[i + 1], ax[i + 2],
                                  ay[i + 2]);
    return 1;
}

/* PolyBezier — draw or record one or more connected cubic Bezier curves.
 * `count` must be 3*n + 1 (at least 4). Does not use or update the DC's
 * current position. */
__declspec(dllexport) BOOL PolyBezier(HDC dc, const void* pts, DWORD count)
{
    if (!pts || count < 4u || ((count - 1u) % 3u) != 0u)
        return 0;
    const POINT* apt = (const POINT*)pts;
    GdiPath* path = gdi32_path_recording(dc);
    if (path)
    {
        if (path->sub_count >= GDI_PATH_MAX_SUBPATHS || path->pt_count >= GDI_PATH_MAX_PTS ||
            count > (DWORD)(GDI_PATH_MAX_PTS - path->pt_count))
            return 0;
        gdi32_path_open_subpath(path, apt[0].x, apt[0].y);
        for (DWORD i = 1u; i < count; ++i)
            gdi32_path_add_point_typed(path, apt[i].x, apt[i].y, (unsigned char)GDI_PT_BEZIERTO);
        return 1;
    }
    HANDLE hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
        return 0;
    for (DWORD i = 1u; i + 2u < count; i += 3u)
    {
        gdi32_stroke_cubic_direct(dc, hwnd, apt[i - 1u].x, apt[i - 1u].y, apt[i].x, apt[i].y, apt[i + 1u].x,
                                  apt[i + 1u].y, apt[i + 2u].x, apt[i + 2u].y);
    }
    return 1;
}

/* PolyBezierTo — draw or record cubic Bezier curves starting from the
 * DC's current position and updating current position to the final
 * endpoint. `count` must be a non-zero multiple of 3. */
__declspec(dllexport) BOOL PolyBezierTo(HDC dc, const void* pts, DWORD count)
{
    if (!pts || count < 3u || (count % 3u) != 0u)
        return 0;
    const POINT* apt = (const POINT*)pts;
    GdiPath* path = gdi32_path_recording(dc);
    if (path)
    {
        const INT need_open = (path->sub_count == 0 || path->sub_closed[path->sub_count - 1]) ? 1 : 0;
        if (need_open && path->sub_count >= GDI_PATH_MAX_SUBPATHS)
            return 0;
        if (path->pt_count + need_open > GDI_PATH_MAX_PTS ||
            count > (DWORD)(GDI_PATH_MAX_PTS - path->pt_count - need_open))
            return 0;
        if (need_open)
            gdi32_path_open_subpath(path, g_cur_x, g_cur_y);
        for (DWORD i = 0u; i < count; ++i)
            gdi32_path_add_point_typed(path, apt[i].x, apt[i].y, (unsigned char)GDI_PT_BEZIERTO);
        g_cur_x = apt[count - 1u].x;
        g_cur_y = apt[count - 1u].y;
        return 1;
    }
    HANDLE hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
        return 0;
    INT px = g_cur_x;
    INT py = g_cur_y;
    for (DWORD i = 0u; i + 2u < count; i += 3u)
    {
        gdi32_stroke_cubic_direct(dc, hwnd, px, py, apt[i].x, apt[i].y, apt[i + 1u].x, apt[i + 1u].y, apt[i + 2u].x,
                                  apt[i + 2u].y);
        px = apt[i + 2u].x;
        py = apt[i + 2u].y;
    }
    g_cur_x = px;
    g_cur_y = py;
    return 1;
}

/* Arc — draw or record an elliptical arc (Win32 AD_COUNTERCLOCKWISE
 * default). Inside a path bracket, opens a new subpath and appends the
 * 1..4 cubic Bezier segments approximating the arc. Does not update
 * the current position. */
__declspec(dllexport) BOOL Arc(HDC dc, INT l, INT t, INT r, INT b, INT x1, INT y1, INT x2, INT y2)
{
    INT ax[13];
    INT ay[13];
    const INT n = GdiArcToBeziers(l, t, r, b, x1, y1, x2, y2, 0, ax, ay, 13);
    if (n < 4)
        return 0;
    GdiPath* path = gdi32_path_recording(dc);
    if (path)
    {
        if (path->sub_count >= GDI_PATH_MAX_SUBPATHS || path->pt_count + n > GDI_PATH_MAX_PTS)
            return 0;
        gdi32_path_open_subpath(path, ax[0], ay[0]);
        for (INT i = 1; i < n; ++i)
            gdi32_path_add_point_typed(path, ax[i], ay[i], (unsigned char)GDI_PT_BEZIERTO);
        return 1;
    }
    HANDLE hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
        return 0;
    for (INT i = 1; i + 2 < n; i += 3)
        gdi32_stroke_cubic_direct(dc, hwnd, ax[i - 1], ay[i - 1], ax[i], ay[i], ax[i + 1], ay[i + 1], ax[i + 2],
                                  ay[i + 2]);
    return 1;
}

/* ArcTo — like Arc, but connects the current position to the arc start
 * point with a line segment and updates the current position to the arc
 * end point. */
__declspec(dllexport) BOOL ArcTo(HDC dc, INT l, INT t, INT r, INT b, INT x1, INT y1, INT x2, INT y2)
{
    INT ax[13];
    INT ay[13];
    const INT n = GdiArcToBeziers(l, t, r, b, x1, y1, x2, y2, 0, ax, ay, 13);
    if (n < 4)
        return 0;
    GdiPath* path = gdi32_path_recording(dc);
    if (path)
    {
        const INT need_open = (path->sub_count == 0 || path->sub_closed[path->sub_count - 1]) ? 1 : 0;
        const INT need_line = (g_cur_x != ax[0] || g_cur_y != ay[0]) ? 1 : 0;
        const INT need_pts = need_open + need_line + (n - 1);
        if (need_open && path->sub_count >= GDI_PATH_MAX_SUBPATHS)
            return 0;
        if (path->pt_count + need_pts > GDI_PATH_MAX_PTS)
            return 0;
        if (need_open)
            gdi32_path_open_subpath(path, g_cur_x, g_cur_y);
        if (need_line)
            gdi32_path_add_point(path, ax[0], ay[0]);
        for (INT i = 1; i < n; ++i)
            gdi32_path_add_point_typed(path, ax[i], ay[i], (unsigned char)GDI_PT_BEZIERTO);
        g_cur_x = ax[n - 1];
        g_cur_y = ay[n - 1];
        return 1;
    }
    HANDLE hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
        return 0;
    if (g_cur_x != ax[0] || g_cur_y != ay[0])
        gdi32_draw_clipped_line(dc, hwnd, g_cur_x, g_cur_y, ax[0], ay[0]);
    for (INT i = 1; i + 2 < n; i += 3)
        gdi32_stroke_cubic_direct(dc, hwnd, ax[i - 1], ay[i - 1], ax[i], ay[i], ax[i + 1], ay[i + 1], ax[i + 2],
                                  ay[i + 2]);
    g_cur_x = ax[n - 1];
    g_cur_y = ay[n - 1];
    return 1;
}

__declspec(dllexport) COLORREF SetPixel(HDC dc, INT x, INT y, COLORREF col)
{
    HANDLE hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
        return (COLORREF)-1;
    /* Clip enforcement is exact for single pixels. A clipped-out
     * pixel is a successful no-op. */
    if (!gdi32_clip_pt_visible(dc, x, y))
        return col;
    if (g_rop2 == GDI32_R2_NOP)
        return g_bk_color;
    col = gdi32_rop2_colour(col);
    register long long r10_c asm("r10") = (long long)(unsigned long long)col;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_GDI_SET_PIXEL), "D"((long long)(unsigned long long)hwnd), "S"((long long)x),
                       "d"((long long)y), "r"(r10_c)
                     : "memory");
    return rv ? col : (COLORREF)-1;
}
__declspec(dllexport) BOOL SetPixelV(HDC dc, INT x, INT y, COLORREF col)
{
    return SetPixel(dc, x, y, col) != (COLORREF)-1;
}
__declspec(dllexport) COLORREF GetPixel(HDC dc, INT x, INT y)
{
    (void)dc;
    (void)x;
    (void)y;
    /* No framebuffer read-back syscall in v1 — return CLR_INVALID
     * so callers that check for it take the "couldn't query"
     * path. Most programs use GetPixel for hit-testing which
     * has other paths. */
    return (COLORREF)-1;
}

/* --- DC state setters / getters ---
 *
 * The kernel stores bk_color, bk_mode per DC but exposes only Set
 * syscalls (which return the *previous* value). To implement the
 * Get* queries without adding new syscalls, we keep a user-side
 * shadow that the Set wrappers maintain. Initialised to the GDI
 * defaults (white background, OPAQUE). Per-DC state would require
 * a DC table here; v0 uses a single module-global — same pattern
 * as g_cur_x/g_cur_y, same single-DC-at-a-time limitation.
 *
 * PolyFillMode is purely user-side (the kernel has no polygon-fill
 * primitive), so it lives only in the shadow — and it is read there:
 * FillPath / StrokeAndFillPath scan-convert against it, ALTERNATE
 * selecting the even-odd rule and WINDING the nonzero rule. */
static INT g_bk_mode = 2;        /* OPAQUE (2) — GDI default */
static INT g_poly_fill_mode = 1; /* ALTERNATE (1) — GDI default */

__declspec(dllexport) COLORREF SetBkColor(HDC dc, COLORREF clr)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_GDI_SET_BK_COLOR), "D"((long long)(unsigned long long)dc), "S"((long long)clr)
                     : "memory");
    COLORREF prev = g_bk_color;
    g_bk_color = clr;
    return prev;
}
__declspec(dllexport) COLORREF GetBkColor(HDC dc)
{
    (void)dc;
    return g_bk_color;
}
__declspec(dllexport) INT SetBkMode(HDC dc, INT mode)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_GDI_SET_BK_MODE), "D"((long long)(unsigned long long)dc), "S"((long long)mode)
                     : "memory");
    INT prev = g_bk_mode;
    g_bk_mode = mode;
    return prev;
}
__declspec(dllexport) INT GetBkMode(HDC dc)
{
    (void)dc;
    return g_bk_mode;
}
__declspec(dllexport) INT SetPolyFillMode(HDC dc, INT mode)
{
    (void)dc;
    if (mode != 1 && mode != 2)
        return 0;
    INT prev = g_poly_fill_mode;
    g_poly_fill_mode = mode;
    return prev;
}
__declspec(dllexport) INT GetPolyFillMode(HDC dc)
{
    (void)dc;
    return g_poly_fill_mode;
}
static INT g_map_mode = 1; /* MM_TEXT */

__declspec(dllexport) INT SetMapMode(HDC dc, INT mode)
{
    (void)dc;
    if (mode < 1 || mode > 8)
        return 0;
    INT prev = g_map_mode;
    g_map_mode = mode;
    return prev;
}
__declspec(dllexport) INT GetMapMode(HDC dc)
{
    (void)dc;
    return g_map_mode;
}
__declspec(dllexport) UINT SetTextAlign(HDC dc, UINT align)
{
    (void)dc;
    (void)align;
    return 0;
}
__declspec(dllexport) COLORREF SetTextColor(HDC dc, COLORREF clr)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_GDI_SET_TEXT_COLOR), "D"((long long)(unsigned long long)dc),
                       "S"((long long)clr)
                     : "memory");
    return (COLORREF)rv;
}

/* GetDeviceCaps — report device capability ints. The kernel's
 * default framebuffer is 32-bpp; hardcode the constants apps
 * routinely query. Index list:
 *   8  = HORZRES        (pixels)
 *   10 = VERTRES        (pixels)
 *   12 = BITSPIXEL      (32)
 *   14 = PLANES         (1)
 *   88 = LOGPIXELSX     (96 — standard DPI)
 *   90 = LOGPIXELSY     (96)
 *   24 = NUMCOLORS      (-1 = "more than 256")
 *   26 = ASPECTX        (36 — square pixels)
 *   40 = ASPECTY        (36)
 *   38 = TECHNOLOGY     (0 = DT_PLOTTER, but 1 = DT_RASDISPLAY is canonical)
 * Anything else returns 0.
 */
__declspec(dllexport) INT GetDeviceCaps(HDC dc, INT index)
{
    (void)dc;
    switch (index)
    {
    case 8:
        return 1024; /* HORZRES — matches the default framebuffer */
    case 10:
        return 768; /* VERTRES */
    case 12:
        return 32; /* BITSPIXEL */
    case 14:
        return 1; /* PLANES */
    case 88:
    case 90:
        return 96; /* LOGPIXELSX/Y */
    case 24:
        return -1; /* NUMCOLORS — "true colour" sentinel */
    case 26:
    case 40:
        return 36; /* ASPECTX/Y — square pixels */
    case 38:
        return 1; /* TECHNOLOGY = DT_RASDISPLAY */
    case 22:
        return 8; /* HORZSIZE — millimetres (ballpark) */
    case 6:
        return 8; /* VERTSIZE */
    default:
        return 0;
    }
}

/* GetTextExtentPoint32A/W — measure text using the DC's selected
 * font. Queries GetTextMetricsA to get the glyph dimensions. */
typedef struct
{
    INT cx;
    INT cy;
} SIZE_GDI;

/* Helper: get the DC's font cell size via GetTextMetrics. */
static void gdi32_font_cell_size(HDC dc, INT* out_w, INT* out_h)
{
    unsigned char tm_buf[57];
    for (int i = 0; i < 57; ++i)
        tm_buf[i] = 0;
    INT* fields = (INT*)tm_buf;
    /* Strip GDI_TAG for window DCs. */
    unsigned long long hdc_val = (unsigned long long)dc;
    if ((hdc_val & GDI_TAG) == GDI_TAG)
        hdc_val = hdc_val & ~GDI_TAG;
    long long ok = gdi32_syscall2(SYS_GDI_GET_TEXT_METRICS, (long long)hdc_val, (long long)(unsigned long long)tm_buf);
    if (ok)
    {
        *out_w = fields[5]; /* tmAveCharWidth */
        *out_h = fields[0]; /* tmHeight */
    }
    else
    {
        *out_w = 8;
        *out_h = 8;
    }
}
__declspec(dllexport) BOOL GetTextExtentPoint32A(HDC dc, const char* str, INT cnt, SIZE_GDI* sz)
{
    (void)str;
    if (sz)
    {
        INT cw, ch;
        gdi32_font_cell_size(dc, &cw, &ch);
        sz->cx = (cnt < 0 ? 0 : cnt) * cw;
        sz->cy = ch;
    }
    return 1;
}
__declspec(dllexport) BOOL GetTextExtentPoint32W(HDC dc, const wchar_t16* str, INT cnt, SIZE_GDI* sz)
{
    (void)str;
    if (sz)
    {
        INT cw, ch;
        gdi32_font_cell_size(dc, &cw, &ch);
        sz->cx = (cnt < 0 ? 0 : cnt) * cw;
        sz->cy = ch;
    }
    return 1;
}
__declspec(dllexport) BOOL GetTextExtentExPointW(HDC dc, const wchar_t16* str, INT cnt, INT max_extent, INT* fit,
                                                 INT* dx, SIZE_GDI* sz)
{
    (void)str;
    (void)max_extent;
    (void)dx;
    if (fit)
        *fit = cnt;
    if (sz)
    {
        INT cw, ch;
        gdi32_font_cell_size(dc, &cw, &ch);
        sz->cx = (cnt < 0 ? 0 : cnt) * cw;
        sz->cy = ch;
    }
    return 1;
}

/* GetTextMetricsA/W — fill a TEXTMETRIC from the DC's selected
 * font via the kernel. Falls back to hardcoded 8x8 if the
 * syscall fails (defensive). */
__declspec(dllexport) BOOL GetTextMetricsA(HDC dc, void* tm)
{
    if (!tm)
        return 0;
    /* Zero the struct first. */
    unsigned char* p = (unsigned char*)tm;
    for (int i = 0; i < 57; ++i)
        p[i] = 0;

    /* Strip GDI_TAG for window DCs so the kernel sees a plain
     * window handle it can look up in WindowDcState. */
    unsigned long long hdc_val = (unsigned long long)dc;
    if ((hdc_val & GDI_TAG) == GDI_TAG)
        hdc_val = hdc_val & ~GDI_TAG;

    long long ok = gdi32_syscall2(SYS_GDI_GET_TEXT_METRICS, (long long)hdc_val, (long long)(unsigned long long)tm);
    if (ok)
        return 1;

    /* Fallback: hardcoded 8x8 metrics. */
    INT* fields = (INT*)tm;
    fields[0] = 8;   /* tmHeight */
    fields[1] = 8;   /* tmAscent */
    fields[5] = 8;   /* tmAveCharWidth */
    fields[6] = 8;   /* tmMaxCharWidth */
    fields[7] = 400; /* tmWeight = FW_NORMAL */
    return 1;
}
__declspec(dllexport) BOOL GetTextMetricsW(HDC dc, void* tm)
{
    return GetTextMetricsA(dc, tm);
}

/* GetCharWidth32A/W — width of each character in the range. Uses
 * the DC's selected font's cell width. */
__declspec(dllexport) BOOL GetCharWidth32A(HDC dc, UINT first, UINT last, INT* widths)
{
    if (!widths || last < first)
        return 0;
    INT cw, ch;
    gdi32_font_cell_size(dc, &cw, &ch);
    UINT n = last - first + 1;
    for (UINT i = 0; i < n; ++i)
        widths[i] = cw;
    return 1;
}
__declspec(dllexport) BOOL GetCharWidth32W(HDC dc, UINT first, UINT last, INT* widths)
{
    return GetCharWidth32A(dc, first, last, widths);
}

/* SetROP2 / GetROP2 — binary raster op. The kernel keeps a per-DC
 * rop2 that the memory-DC paint helpers honour (R2_BLACK / R2_NOT /
 * R2_XORPEN / R2_COPYPEN / R2_WHITE); the user shadow answers
 * GetROP2 and drives the window-DC colour transform (see
 * gdi32_rop2_colour). */
#define SYS_GDI_SET_ROP2 229

__declspec(dllexport) INT SetROP2(HDC dc, INT mode)
{
    if (mode < 1 || mode > 16)
        return 0;
    (void)gdi32_syscall2(SYS_GDI_SET_ROP2, (long long)(unsigned long long)dc, (long long)mode);
    INT prev = g_rop2;
    g_rop2 = mode;
    return prev;
}
__declspec(dllexport) INT GetROP2(HDC dc)
{
    (void)dc;
    return g_rop2;
}

/* GetClipBox / IntersectClipRect / ExcludeClipRect are implemented
 * with the DC clip engine at the end of this file (they need the
 * clip pool that lives below the Region API). */

__declspec(dllexport) INT SetStretchBltMode(HDC dc, INT mode)
{
    (void)dc;
    (void)mode;
    return 1;
}

__declspec(dllexport) INT GetStretchBltMode(HDC dc)
{
    (void)dc;
    return 1;
}

/* --- Path API ---
 *
 * BeginPath opens a path bracket on the DC: subsequent MoveTo /
 * LineTo / Polyline / Polygon append to the path instead of
 * painting (see the recorder hooks above). EndPath closes the
 * bracket. StrokePath replays each recorded segment as a line;
 * FillPath scan-converts the path's interior and paints it with the
 * current brush; StrokeAndFillPath does both.
 *
 * The kernel exposes no polygon-fill primitive, so the interior fill
 * is scan-converted here and emitted as horizontal spans through
 * SYS_GDI_FILL_RECT. The geometry (edge list, active-edge scan,
 * ALTERNATE / WINDING rules) lives in gdi32_fill.h so it can be
 * unit-tested on the host (tests/host/test_gdi32_fill.cpp) — the
 * same split gdi32_region.h uses for the HRGN math.
 */
#include "gdi32_fill.h"

/* Span sink for the scan converter: turns each run of interior
 * pixels into a clipped kernel fill.
 *
 * Consecutive scanlines with identical x extents are coalesced into
 * one taller rect before the syscall. Every SYS_GDI_FILL_RECT drives
 * a full desktop recompose in the kernel, so collapsing an axis-
 * aligned shape from one call per scanline down to one call total is
 * the difference between a usable FillPath and a visible stall. */
typedef struct
{
    HDC dc;
    HANDLE hwnd;
    COLORREF col;
    INT px0; /* pending run: x in [px0, px1), y in [py, py + ph) */
    INT px1;
    INT py;
    INT ph;
    int pending;
} GdiFillSink;

static void gdi32_fill_flush(GdiFillSink* s)
{
    if (!s->pending)
        return;
    s->pending = 0;
    /* Clip enforcement matches FillRect: the run decomposes exactly,
     * one kernel fill per surviving clip piece. */
    (void)gdi32_fill_clipped(s->dc, s->hwnd, s->px0, s->py, s->px1, s->py + s->ph, s->col);
}

static void gdi32_fill_span(void* ctx, int y, int x0, int x1)
{
    GdiFillSink* s = (GdiFillSink*)ctx;
    /* Directly below the pending run and the same width — grow it. */
    if (s->pending && x0 == s->px0 && x1 == s->px1 && y == s->py + s->ph)
    {
        ++s->ph;
        return;
    }
    gdi32_fill_flush(s);
    s->px0 = x0;
    s->px1 = x1;
    s->py = y;
    s->ph = 1;
    s->pending = 1;
}

/* Scan-convert the recorded path's interior and paint it with the
 * current brush colour, honouring the DC's polygon fill mode.
 *
 * Returns 1 if the interior was scanned (a path enclosing no area
 * legitimately paints nothing), 0 if the geometry could not be
 * scanned — a coordinate outside the arithmetic-safe range, more
 * edges than the path can hold, or a scanline crossed by more than
 * GDI_FILL_MAX_CROSSINGS edges. */
static BOOL gdi32_path_fill_interior(HDC dc, HANDLE hwnd, GdiPath* p)
{
    /* One edge per recorded point is the worst case (every point
     * contributes exactly one closing edge). At ~5 KB that frame is over
     * the 4 KB threshold where the Windows ABI makes the compiler emit a
     * __chkstk stack probe -- a symbol this freestanding -nostdlib DLL has
     * no provider for, so the link fails outright (the i386 __chkstk in
     * msvcrt_32/chkstk.S is the wrong architecture). Static keeps it out of
     * the frame entirely. The path recorder it reads from is already
     * module-global (the path slots, g_poly_fill_mode, g_cur_brush), so
     * this adds no reentrancy limit that was not already there.
     * GAP: not reentrant -- one thread may fill one path at a time. This
     * module has no lock at all (the pools, the module heap, the current
     * position and the brush / ROP shadows are bare globals), so moving
     * this one table to per-call storage would not make a fill
     * thread-safe. The fix is a module-wide GDI lock, which needs a
     * blocking wait primitive this DLL has no syscall for. */
    static GdiFillEdge edges[GDI_PATH_MAX_PTS];
    GdiFillSink sink;
    if (g_cur_brush && gdi32_brush_is_null(g_cur_brush))
        return 1;
    sink.dc = dc;
    sink.hwnd = hwnd;
    sink.col = g_cur_brush ? gdi32_brush_colour(g_cur_brush) : 0u;
    sink.px0 = 0;
    sink.px1 = 0;
    sink.py = 0;
    sink.ph = 0;
    sink.pending = 0;

    const int mode = (g_poly_fill_mode == 2) ? GDI_FILL_WINDING : GDI_FILL_ALTERNATE;
    const int spans = GdiFillPathSpans(p->pts_x, p->pts_y, p->pt_count, p->sub_start, p->sub_count, mode, edges,
                                       GDI_PATH_MAX_PTS, gdi32_fill_span, &sink);
    if (spans < 0)
        return 0;
    gdi32_fill_flush(&sink);
    return 1;
}

/* Release a path slot without replaying it. Shared by the non-window
 * DC early-outs below, which consume the path and report success. */
static BOOL gdi32_path_discard(GdiPath* p)
{
    p->dc = (HDC)0;
    p->recording = 0;
    p->closed = 0;
    p->pt_count = 0;
    p->sub_count = 0;
    return 1;
}

/* Drop whatever path `dc` holds (recording or closed) and free its
 * slot. Called when the DC goes away, so an abandoned BeginPath
 * bracket cannot pin a slot for the life of the process. */
static void gdi32_path_release(HDC dc)
{
    if (!dc)
        return;
    GdiPath* p = gdi32_path_find(dc);
    if (p)
        (void)gdi32_path_discard(p);
}

/* Replay one path slot via the per-segment clipped line; if `close`,
 * also draw the closing edge of every subpath. Resets the slot to
 * free afterwards (Stroke/Fill discard the path, matching GDI). */
static BOOL gdi32_path_replay(HDC dc, HANDLE hwnd, GdiPath* p, BOOL close)
{
    for (INT s = 0; s < p->sub_count; ++s)
    {
        INT start = p->sub_start[s];
        INT end = (s + 1 < p->sub_count) ? p->sub_start[s + 1] : p->pt_count;
        for (INT i = start; i + 1 < end; ++i)
            (void)gdi32_line_clipped(dc, hwnd, p->pts_x[i], p->pts_y[i], p->pts_x[i + 1], p->pts_y[i + 1], 0);
        /* Close the figure if requested (FillPath) or if CloseFigure
         * marked this subpath closed. */
        if ((close || p->sub_closed[s]) && end - start >= 2)
            (void)gdi32_line_clipped(dc, hwnd, p->pts_x[end - 1], p->pts_y[end - 1], p->pts_x[start], p->pts_y[start],
                                     0);
    }
    p->dc = (HDC)0;
    p->recording = 0;
    p->closed = 0;
    p->pt_count = 0;
    p->sub_count = 0;
    return 1;
}

__declspec(dllexport) BOOL BeginPath(HDC dc)
{
    if (!dc)
        return 0;
    /* Reuse an existing slot for this DC, else grab a free one, else
     * grow the pool. Fails only when the module heap is exhausted. */
    GdiPath* p = gdi32_path_acquire(dc);
    if (!p)
        return 0;
    p->dc = dc;
    p->recording = 1;
    p->closed = 0;
    p->pt_count = 0;
    p->sub_count = 0;
    return 1;
}

__declspec(dllexport) BOOL EndPath(HDC dc)
{
    GdiPath* p = gdi32_path_recording(dc);
    if (!p)
        return 0;
    p->recording = 0;
    p->closed = 1;
    return 1;
}

__declspec(dllexport) BOOL CloseFigure(HDC dc)
{
    GdiPath* p = gdi32_path_recording(dc);
    if (!p || p->sub_count == 0)
        return 0;
    /* Mark the current (last) subpath closed; the next MoveTo opens
     * a fresh one, matching GDI's CloseFigure semantics. */
    p->sub_closed[p->sub_count - 1] = 1;
    if (p->pt_count > 0)
        p->pt_type[p->pt_count - 1] |= (unsigned char)GDI_PT_CLOSEFIGURE;
    return 1;
}

__declspec(dllexport) BOOL StrokePath(HDC dc)
{
    GdiPath* p = gdi32_path_find(dc);
    if (!p || !p->closed)
        return 0;
    HANDLE hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
    {
        /* Non-window DC has no line primitive — discard and report
         * success (the path was consumed). */
        return gdi32_path_discard(p);
    }
    if (!gdi32_path_flatten_in_place(p))
    {
        (void)gdi32_path_discard(p);
        return 0;
    }
    return gdi32_path_replay(dc, hwnd, p, 0);
}

/* FillPath — fill the path's interior with the current brush, then
 * discard the path. All open figures are closed implicitly, as GDI
 * specifies. The outline is NOT stroked; that is StrokeAndFillPath's
 * job. */
__declspec(dllexport) BOOL FillPath(HDC dc)
{
    GdiPath* p = gdi32_path_find(dc);
    if (!p || !p->closed)
        return 0;
    HANDLE hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
    {
        /* Non-window DC has no fill primitive — discard and report
         * success (the path was consumed). */
        return gdi32_path_discard(p);
    }
    if (!gdi32_path_flatten_in_place(p))
    {
        (void)gdi32_path_discard(p);
        return 0;
    }
    const BOOL ok = gdi32_path_fill_interior(dc, hwnd, p);
    (void)gdi32_path_discard(p);
    return ok;
}

/* StrokeAndFillPath — fill the interior with the current brush and
 * stroke every (implicitly closed) outline with the current pen.
 * Fill first so the outline lands on top, matching GDI. */
__declspec(dllexport) BOOL StrokeAndFillPath(HDC dc)
{
    GdiPath* p = gdi32_path_find(dc);
    if (!p || !p->closed)
        return 0;
    HANDLE hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
    {
        return gdi32_path_discard(p);
    }
    if (!gdi32_path_flatten_in_place(p))
    {
        (void)gdi32_path_discard(p);
        return 0;
    }
    const BOOL ok = gdi32_path_fill_interior(dc, hwnd, p);
    /* gdi32_path_replay resets the slot on its way out. */
    (void)gdi32_path_replay(dc, hwnd, p, 1);
    return ok;
}

/* FlattenPath — convert every cubic Bezier curve in the closed path
 * into adaptive PT_LINETO segments via GdiPathFlatten. Preserves
 * PT_CLOSEFIGURE flags and fails closed without mutating the path if
 * capacity is exceeded. */
__declspec(dllexport) BOOL FlattenPath(HDC dc)
{
    GdiPath* p = gdi32_path_find(dc);
    if (!p || !p->closed)
        return 0;
    return gdi32_path_flatten_in_place(p);
}

/* WidenPath — replace the closed path with the closed outline polygon
 * that StrokePath would paint with the DC's currently selected pen
 * width, so a subsequent FillPath paints the stroke ribbon as an area.
 * Uses static scratch buffers to stay well under the 4 KB __chkstk
 * stack-probe threshold and fails closed without corrupting the path
 * on capacity overflow. */
__declspec(dllexport) BOOL WidenPath(HDC dc)
{
    static INT s_widen_flat_x[GDI_PATH_MAX_PTS];
    static INT s_widen_flat_y[GDI_PATH_MAX_PTS];
    static unsigned char s_widen_flat_t[GDI_PATH_MAX_PTS];
    static INT s_widen_out_x[GDI_PATH_MAX_PTS];
    static INT s_widen_out_y[GDI_PATH_MAX_PTS];
    static unsigned char s_widen_out_t[GDI_PATH_MAX_PTS];

    GdiPath* p = gdi32_path_find(dc);
    if (!p || !p->closed)
        return 0;

    INT flat_count = 0;
    if (!GdiPathFlatten(p->pts_x, p->pts_y, p->pt_type, p->pt_count, GDI_BEZIER_DEFAULT_TOL_Q8, s_widen_flat_x,
                        s_widen_flat_y, s_widen_flat_t, GDI_PATH_MAX_PTS, &flat_count))
        return 0;

    const INT pen_w = gdi32_dc_get_pen_width(dc);
    INT wide_count = 0;
    if (!GdiPathWiden(s_widen_flat_x, s_widen_flat_y, s_widen_flat_t, flat_count, pen_w, GDI_WIDEN_DEFAULT_MITER_LIMIT,
                      s_widen_out_x, s_widen_out_y, s_widen_out_t, GDI_PATH_MAX_PTS, &wide_count))
        return 0;

    INT out_subs = 0;
    for (INT i = 0; i < wide_count; ++i)
    {
        if (GdiPtBaseType(s_widen_out_t[i]) == GDI_PT_MOVETO)
            ++out_subs;
    }
    if (out_subs > GDI_PATH_MAX_SUBPATHS)
        return 0;

    for (INT i = 0; i < wide_count; ++i)
    {
        p->pts_x[i] = s_widen_out_x[i];
        p->pts_y[i] = s_widen_out_y[i];
        p->pt_type[i] = s_widen_out_t[i];
    }
    p->pt_count = wide_count;
    gdi32_path_rebuild_subpaths(p);
    return 1;
}

/* AbortPath — discard a path (recording or closed) without replaying.
 * Matches GDI's AbortPath, which resets the DC's path state. */
__declspec(dllexport) BOOL AbortPath(HDC dc)
{
    GdiPath* p = gdi32_path_find(dc);
    if (!p)
        return 0;
    return gdi32_path_discard(p);
}

/* GetPath — retrieve the recorded path points and types.
 *
 * If `pts` is NULL, returns the point count (so the caller can
 * allocate). Otherwise fills `pts` (array of POINT) and `types`
 * (array of BYTE: PT_MOVETO=6, PT_LINETO=2, PT_BEZIERTO=4,
 * PT_CLOSEFIGURE=1 flag). `buf_count` is the size of both arrays; if
 * the path has more points than that, the call fails. Returns -1 on
 * error. */
#define PT_MOVETO 0x06
#define PT_LINETO 0x02
#define PT_BEZIERTO 0x04
#define PT_CLOSEFIGURE 0x01

__declspec(dllexport) INT GetPath(HDC dc, void* pts, unsigned char* types, INT buf_count)
{
    GdiPath* p = gdi32_path_find(dc);
    if (!p || !p->closed)
        return -1;
    if (!pts || !types)
        return p->pt_count; /* query mode */
    if (buf_count < p->pt_count)
        return -1;

    POINT* out = (POINT*)pts;
    for (INT i = 0; i < p->pt_count; ++i)
    {
        out[i].x = p->pts_x[i];
        out[i].y = p->pts_y[i];
        types[i] = p->pt_type[i];
    }
    return p->pt_count;
}

/* PathToRegion is defined after the Region API section (it needs
 * GdiRegion / HRGN / gdi32_rgn_alloc which are declared below). */

/* --- Region API ---
 *
 * The pure rect-list geometry (bbox, point/rect containment, offset,
 * equality) lives in gdi32_region.h so it can be unit-tested on the
 * host (tests/host/test_gdi32_region.cpp); the growable rect list and
 * the exact band-sweep set algebra are the gdi32_rl_* helpers at the
 * top of this file (tests/host/test_gdi32_clip_engine.cpp). This
 * section owns the HRGN pool and the dllexport wrappers.
 *
 * Regions are user-mode rectangle lists held in canonical banded form
 * (see gdi32_rl_combine): pairwise disjoint, sorted, and minimal, so
 * two regions covering the same pixels hold identical lists. A list
 * of up to GDI_RL_INLINE rects lives inside the slot; a larger one
 * moves to a module-heap block the slot owns. CombineRgn is exact for
 * every mode and every operand -- there is no rect cap and no
 * bounding-box fallback; it fails (ERROR, destination untouched) only
 * when that allocation fails.
 *
 * The handle is an index into the slot pool, tagged GDI_RGN_TAG so
 * DeleteObject can free the slot and the kernel-bitmap branch never
 * mistakes it for a bitmap. The pool is GDI_RGN_SLOTS static slots
 * plus chunks of GDI_RGN_CHUNK_SLOTS allocated on demand (kept and
 * reused, never returned), up to GDI_RGN_HANDLE_LIMIT live regions --
 * the Win32 per-process GDI handle quota, past which CreateRectRgn
 * returns NULL just as it does on Windows.
 *
 * Thread affinity: none enforced. Like the rest of this module the
 * pools are unsynchronised; callers serialise GDI use per process.
 */
#define GDI_RGN_SLOTS 16
#define GDI_RGN_CHUNK_SLOTS 64
#define GDI_RGN_MAX_CHUNKS 156
#define GDI_RGN_HANDLE_LIMIT (GDI_RGN_SLOTS + GDI_RGN_MAX_CHUNKS * GDI_RGN_CHUNK_SLOTS) /* 10000 */
#define GDI_RGN_ELLIPSE_BANDS 8
#define GDI_RGN_TAG 0x52470000ULL /* 'RG' — region handle tag */
#define GDI_RGN_TAG_MASK 0xFFFF0000ULL

#define RGN_AND 1
#define RGN_OR 2
#define RGN_XOR 3
#define RGN_DIFF 4
#define RGN_COPY 5

#define RGN_NULLREGION 1
#define RGN_SIMPLEREGION 2
#define RGN_COMPLEXREGION 3
#define RGN_ERROR 0

/* The combine modes are passed straight through to gdi32_rl_combine. */
typedef char gdi32_rgn_op_numbering_check[(RGN_AND == GDI_RL_OP_AND && RGN_OR == GDI_RL_OP_OR &&
                                           RGN_XOR == GDI_RL_OP_XOR && RGN_DIFF == GDI_RL_OP_DIFF)
                                              ? 1
                                              : -1];

/* Pure rect-list geometry (host-tested freestanding header). RECT and
 * GdiRgnRect are both four ints in the same order; the wrappers copy
 * field-by-field rather than pun, so no layout assumption is baked in. */
#include "gdi32_region.h"

typedef void* HRGN;

typedef struct
{
    BOOL used;
    GdiRectList list; /* canonical banded rects; owns its heap block */
} GdiRegion;

static GdiRegion g_regions[GDI_RGN_SLOTS];
static GdiRegion* g_region_chunks[GDI_RGN_MAX_CHUNKS]; /* each GDI_RGN_CHUNK_SLOTS slots, or NULL */

/* Pool slot for a handle index, or NULL if its chunk was never
 * allocated / the index is out of range. */
static GdiRegion* gdi32_rgn_slot(unsigned idx)
{
    if (idx < GDI_RGN_SLOTS)
        return &g_regions[idx];
    const unsigned ext = idx - GDI_RGN_SLOTS;
    const unsigned chunk = ext / GDI_RGN_CHUNK_SLOTS;
    if (chunk >= GDI_RGN_MAX_CHUNKS || !g_region_chunks[chunk])
        return (GdiRegion*)0;
    return &g_region_chunks[chunk][ext % GDI_RGN_CHUNK_SLOTS];
}

/* Map an HRGN back to its pool slot, or NULL if the handle isn't
 * one of ours / is stale. */
static GdiRegion* gdi32_rgn_resolve(HRGN h)
{
    unsigned long long v = (unsigned long long)h;
    if ((v & GDI_RGN_TAG_MASK) != GDI_RGN_TAG)
        return (GdiRegion*)0;
    GdiRegion* rg = gdi32_rgn_slot((unsigned)(v & 0xFFFFULL));
    if (!rg || !rg->used)
        return (GdiRegion*)0;
    return rg;
}

static HRGN gdi32_rgn_handle(unsigned idx)
{
    return (HRGN)(GDI_RGN_TAG | (unsigned long long)idx);
}

/* Claim a free slot (empty region). Scans the static slots, then the
 * chunks in order, allocating the first missing chunk when every
 * existing slot is taken. NULL when GDI_RGN_HANDLE_LIMIT regions are
 * live or the module heap cannot supply a new chunk. */
static GdiRegion* gdi32_rgn_alloc(unsigned* out_idx)
{
    for (unsigned i = 0; i < GDI_RGN_SLOTS; ++i)
    {
        if (!g_regions[i].used)
        {
            g_regions[i].used = 1;
            gdi32_rl_clear(&g_regions[i].list);
            *out_idx = i;
            return &g_regions[i];
        }
    }
    for (unsigned c = 0; c < GDI_RGN_MAX_CHUNKS; ++c)
    {
        if (!g_region_chunks[c])
        {
            GdiRegion* fresh =
                (GdiRegion*)gdi32_rl_mem_alloc((unsigned long long)GDI_RGN_CHUNK_SLOTS * sizeof(GdiRegion));
            if (!fresh)
                return (GdiRegion*)0;
            for (unsigned i = 0; i < GDI_RGN_CHUNK_SLOTS; ++i)
            {
                fresh[i].used = 0;
                gdi32_rl_init(&fresh[i].list);
            }
            g_region_chunks[c] = fresh;
        }
        GdiRegion* chunk = g_region_chunks[c];
        for (unsigned i = 0; i < GDI_RGN_CHUNK_SLOTS; ++i)
        {
            if (!chunk[i].used)
            {
                chunk[i].used = 1;
                gdi32_rl_clear(&chunk[i].list);
                *out_idx = GDI_RGN_SLOTS + c * GDI_RGN_CHUNK_SLOTS + i;
                return &chunk[i];
            }
        }
    }
    return (GdiRegion*)0;
}

/* Reset a region to one rect (normalised by the caller), or to the
 * empty region when the rect encloses no area. Cannot fail: a single
 * rect always fits the inline storage. */
static void gdi32_rgn_set_rect(GdiRegion* rg, INT l, INT t, INT r, INT b)
{
    gdi32_rl_clear(&rg->list);
    if (r > l && b > t)
    {
        rg->list.inl[0].left = l;
        rg->list.inl[0].top = t;
        rg->list.inl[0].right = r;
        rg->list.inl[0].bottom = b;
        rg->list.count = 1;
    }
}

/* RGN_* complexity code for a rect count. */
static INT gdi32_rl_complexity(const GdiRectList* l)
{
    if (l->count == 0)
        return RGN_NULLREGION;
    return l->count == 1 ? RGN_SIMPLEREGION : RGN_COMPLEXREGION;
}

static INT gdi32_rgn_complexity(const GdiRegion* rg)
{
    return gdi32_rl_complexity(&rg->list);
}

/* CreateRectRgn -- NULL when the region pool is at the GDI handle
 * quota or its next chunk cannot be allocated. */
__declspec(dllexport) HRGN CreateRectRgn(INT l, INT t, INT r, INT b)
{
    unsigned idx;
    GdiRegion* rg = gdi32_rgn_alloc(&idx);
    if (!rg)
        return (HRGN)0;
    /* Normalise so left<=right, top<=bottom (GDI does the same). */
    if (r < l)
    {
        INT tmp = l;
        l = r;
        r = tmp;
    }
    if (b < t)
    {
        INT tmp = t;
        t = b;
        b = tmp;
    }
    gdi32_rgn_set_rect(rg, l, t, r, b);
    return gdi32_rgn_handle(idx);
}

__declspec(dllexport) HRGN CreateRectRgnIndirect(const void* prc)
{
    if (!prc)
        return (HRGN)0;
    const RECT* rc = (const RECT*)prc;
    return CreateRectRgn(rc->left, rc->top, rc->right, rc->bottom);
}

/* CombineRgn -- exact for RGN_AND / OR / XOR / DIFF / COPY. The
 * result is built in a temporary list and moved into hDst only on
 * success, so hDst may alias either source (Win32 allows
 * CombineRgn(h, h, other, ...)) and is left untouched on ERROR. */
__declspec(dllexport) INT CombineRgn(HRGN hDst, HRGN hSrc1, HRGN hSrc2, INT mode)
{
    GdiRegion* dst = gdi32_rgn_resolve(hDst);
    GdiRegion* s1 = gdi32_rgn_resolve(hSrc1);
    if (!dst || !s1)
        return RGN_ERROR;

    if (mode == RGN_COPY)
    {
        if (dst != s1 && !gdi32_rl_assign(&dst->list, gdi32_rl_cdata(&s1->list), s1->list.count))
            return RGN_ERROR;
        return gdi32_rgn_complexity(dst);
    }

    GdiRegion* s2 = gdi32_rgn_resolve(hSrc2);
    if (!s2)
        return RGN_ERROR;
    if (mode != RGN_AND && mode != RGN_OR && mode != RGN_XOR && mode != RGN_DIFF)
        return RGN_ERROR;

    GdiRectList res;
    gdi32_rl_init(&res);
    if (!gdi32_rl_combine(&res, gdi32_rl_cdata(&s1->list), s1->list.count, gdi32_rl_cdata(&s2->list), s2->list.count,
                          mode))
        return RGN_ERROR;
    gdi32_rl_move(&dst->list, &res);
    return gdi32_rgn_complexity(dst);
}

/* DeleteObject hook: if `obj` is one of our region handles, free
 * its slot (and any heap rect storage) and return 1. Returns 0 for
 * any non-region handle so DeleteObject continues to its
 * kernel-bitmap path. */
static int gdi32_region_delete(HGDIOBJ obj)
{
    GdiRegion* rg = gdi32_rgn_resolve((HRGN)obj);
    if (!rg)
        return 0;
    gdi32_rl_clear(&rg->list);
    rg->used = 0;
    return 1;
}

/* GetRgnBox — fill *prc with the region bounding box; return the
 * region complexity (RGN_NULLREGION / SIMPLEREGION / COMPLEXREGION),
 * or RGN_ERROR for a bad handle / null pointer. */
__declspec(dllexport) INT GetRgnBox(HRGN hrgn, RECT* prc)
{
    GdiRegion* rg = gdi32_rgn_resolve(hrgn);
    if (!rg || !prc)
        return RGN_ERROR;
    GdiRgnRect box;
    GdiRgnBBox(gdi32_rl_cdata(&rg->list), rg->list.count, &box);
    prc->left = box.left;
    prc->top = box.top;
    prc->right = box.right;
    prc->bottom = box.bottom;
    return gdi32_rgn_complexity(rg);
}

/* PtInRegion — TRUE if point (x,y) is inside the region (half-open). */
__declspec(dllexport) BOOL PtInRegion(HRGN hrgn, INT x, INT y)
{
    GdiRegion* rg = gdi32_rgn_resolve(hrgn);
    if (!rg)
        return 0;
    return GdiRgnPtIn(gdi32_rl_cdata(&rg->list), rg->list.count, x, y) ? 1 : 0;
}

/* RectInRegion — TRUE if any part of *prc lies within the region. */
__declspec(dllexport) BOOL RectInRegion(HRGN hrgn, const RECT* prc)
{
    GdiRegion* rg = gdi32_rgn_resolve(hrgn);
    if (!rg || !prc)
        return 0;
    GdiRgnRect q = {prc->left, prc->top, prc->right, prc->bottom};
    GdiRgnNormRect(&q); /* a user RECT may be inverted */
    return GdiRgnRectIn(gdi32_rl_cdata(&rg->list), rg->list.count, &q) ? 1 : 0;
}

/* OffsetRgn -- translate the region in place; return its complexity.
 * Translation preserves the canonical order. */
__declspec(dllexport) INT OffsetRgn(HRGN hrgn, INT dx, INT dy)
{
    GdiRegion* rg = gdi32_rgn_resolve(hrgn);
    if (!rg)
        return RGN_ERROR;
    GdiRgnOffset(gdi32_rl_data(&rg->list), rg->list.count, dx, dy);
    return gdi32_rgn_complexity(rg);
}

/* SetRectRgn — reset an existing region to a single rectangle. */
__declspec(dllexport) BOOL SetRectRgn(HRGN hrgn, INT l, INT t, INT r, INT b)
{
    GdiRegion* rg = gdi32_rgn_resolve(hrgn);
    if (!rg)
        return 0;
    GdiRgnRect nr = {l, t, r, b};
    if (GdiRgnNormRect(&nr))
        gdi32_rgn_set_rect(rg, nr.left, nr.top, nr.right, nr.bottom);
    else
        gdi32_rgn_set_rect(rg, 0, 0, 0, 0); /* degenerate rect -> empty region */
    return 1;
}

/* EqualRgn -- TRUE if the two regions cover the same pixels. Every
 * region is stored canonically, so that is a rect-for-rect compare. */
__declspec(dllexport) BOOL EqualRgn(HRGN h1, HRGN h2)
{
    GdiRegion* a = gdi32_rgn_resolve(h1);
    GdiRegion* b = gdi32_rgn_resolve(h2);
    if (!a || !b)
        return 0;
    return GdiRgnEqual(gdi32_rl_cdata(&a->list), a->list.count, gdi32_rl_cdata(&b->list), b->list.count) ? 1 : 0;
}

/* CreateEllipticRgn — build a region approximating an axis-aligned
 * ellipse. Uses the scan-line decomposition in gdi32_region.h,
 * bounded to GDI_RGN_ELLIPSE_BANDS bands. */
__declspec(dllexport) HRGN CreateEllipticRgn(INT l, INT t, INT r, INT b)
{
    GdiRgnRect buf[GDI_RGN_ELLIPSE_BANDS];
    int n = GdiRgnEllipseRects(l, t, r, b, buf, GDI_RGN_ELLIPSE_BANDS);
    if (n <= 0)
    {
        /* Degenerate — return an empty region (matching GDI). */
        return CreateRectRgn(0, 0, 0, 0);
    }
    unsigned idx;
    GdiRegion* rg = gdi32_rgn_alloc(&idx);
    if (!rg)
        return (HRGN)0;
    /* Canonicalise (bands of equal extent merge). */
    if (!gdi32_rl_combine(&rg->list, buf, n, (const GdiRgnRect*)0, 0, GDI_RL_OP_OR))
    {
        rg->used = 0;
        return (HRGN)0;
    }
    return gdi32_rgn_handle(idx);
}

/* --- DC clip regions ---------------------------------------------
 *
 * Per-DC clip state, keyed by HDC in a pool of slots (same pattern
 * as the path slots): GDI_CLIP_SLOTS static slots plus chunks of
 * GDI_CLIP_CHUNK_SLOTS allocated on demand (kept and reused), so any
 * number of DCs can hold a clip at once. A clip call fails (ERROR)
 * only when such an allocation fails, and then leaves the DC's
 * previous clip in force.
 *
 * A DC with no slot has NO clip -- the implicit clip is the whole
 * device surface. A slot with count == 0 is a legitimately EMPTY
 * clip (everything clipped out), reachable via IntersectClipRect
 * with a disjoint rect. The clip is a canonical rect list like a
 * region's, and every combine is exact (no rect cap, no bounding-box
 * collapse).
 *
 * Enforcement is user-side, in the draw wrappers above. Exact:
 * fills (FillRect / FillPath spans), SetPixel, rectangle outlines
 * (FrameRect / Rectangle), axis-aligned lines, and 1:1 blits
 * (BitBlt). Nothing-outside-the-clip but not pixel-identical to the
 * unclipped raster: diagonal lines and partially clipped ellipse
 * outlines (see gdi32_line_clipped / gdi32_ellipse_clipped). Per
 * glyph cell rather than per pixel: text (see gdi32_text_clipped).
 * GAP: not clipped at all when partially visible -- DrawTextW (the
 * kernel lays the text out) and the scaled blits StretchBlt /
 * StretchDIBits / SetDIBitsToDevice (cutting the destination would
 * change the source sampling grid). All of the above residue needs
 * the same thing: a clip rect list carried on the compositor's
 * display-list primitives, i.e. new kernel ABI.
 */
#define GDI_CLIP_SLOTS 8
#define GDI_CLIP_CHUNK_SLOTS 16
#define GDI_DEVICE_W 1024 /* keep in sync with GetDeviceCaps HORZRES */
#define GDI_DEVICE_H 768  /* keep in sync with GetDeviceCaps VERTRES */

typedef struct
{
    HDC dc;           /* 0 == free slot */
    GdiRectList list; /* canonical banded rects; owns its heap block */
} GdiDcClip;

typedef struct GdiDcClipChunk
{
    struct GdiDcClipChunk* next;
    GdiDcClip slots[GDI_CLIP_CHUNK_SLOTS];
} GdiDcClipChunk;

static GdiDcClip g_dc_clips[GDI_CLIP_SLOTS];
static GdiDcClipChunk* g_dc_clip_chunks;

/* Slot whose owner is `key`; key == 0 finds a free slot. */
static GdiDcClip* gdi32_clip_scan(HDC key)
{
    for (int i = 0; i < GDI_CLIP_SLOTS; ++i)
    {
        if (g_dc_clips[i].dc == key)
            return &g_dc_clips[i];
    }
    for (GdiDcClipChunk* c = g_dc_clip_chunks; c; c = c->next)
    {
        for (int i = 0; i < GDI_CLIP_CHUNK_SLOTS; ++i)
        {
            if (c->slots[i].dc == key)
                return &c->slots[i];
        }
    }
    return (GdiDcClip*)0;
}

static GdiDcClip* gdi32_clip_find(HDC dc)
{
    if (!dc)
        return (GdiDcClip*)0;
    return gdi32_clip_scan(dc);
}

/* The DC's slot, claiming a free one (as an EMPTY clip the caller
 * must fill) or growing the pool if it has none. NULL only when the
 * module heap cannot supply a new chunk. */
static GdiDcClip* gdi32_clip_get(HDC dc)
{
    if (!dc)
        return (GdiDcClip*)0;
    GdiDcClip* s = gdi32_clip_scan(dc);
    if (s)
        return s;
    s = gdi32_clip_scan((HDC)0);
    if (!s)
    {
        GdiDcClipChunk* c = (GdiDcClipChunk*)gdi32_rl_mem_alloc(sizeof(GdiDcClipChunk));
        if (!c)
            return (GdiDcClip*)0;
        for (int i = 0; i < GDI_CLIP_CHUNK_SLOTS; ++i)
        {
            c->slots[i].dc = (HDC)0;
            gdi32_rl_init(&c->slots[i].list);
        }
        c->next = g_dc_clip_chunks;
        g_dc_clip_chunks = c;
        s = &c->slots[0];
    }
    s->dc = dc;
    gdi32_rl_clear(&s->list);
    return s;
}

static void gdi32_clip_release(HDC dc)
{
    GdiDcClip* s = gdi32_clip_find(dc);
    if (s)
    {
        gdi32_rl_clear(&s->list);
        s->dc = (HDC)0;
    }
}

/* A clip slot's rects -- or, for a DC with no clip (s == NULL), the
 * device rect written to *dev. Returns the list and sets *out_n. */
static const GdiRgnRect* gdi32_clip_base_rects(const GdiDcClip* s, GdiRgnRect* dev, int* out_n)
{
    if (!s)
    {
        dev->left = 0;
        dev->top = 0;
        dev->right = GDI_DEVICE_W;
        dev->bottom = GDI_DEVICE_H;
        *out_n = 1;
        return dev;
    }
    *out_n = s->list.count;
    return gdi32_rl_cdata(&s->list);
}

/* Install a computed clip on `dc`, taking ownership of `res` (always
 * left empty). Returns the new complexity, or RGN_ERROR -- previous
 * clip untouched -- when no slot can be had. */
static INT gdi32_clip_install(HDC dc, GdiRectList* res)
{
    GdiDcClip* s = gdi32_clip_get(dc);
    if (!s)
    {
        gdi32_rl_clear(res);
        return RGN_ERROR;
    }
    gdi32_rl_move(&s->list, res);
    return gdi32_rl_complexity(&s->list);
}

/* Enforcement helpers (forward-declared near the top of the file). */
static const GdiRgnRect* gdi32_clip_rects(HDC dc, int* out_n)
{
    const GdiDcClip* s = gdi32_clip_find(dc);
    if (!s)
    {
        *out_n = -1;
        return (const GdiRgnRect*)0;
    }
    *out_n = s->list.count;
    return gdi32_rl_cdata(&s->list);
}

static int gdi32_clip_pt_visible(HDC dc, INT x, INT y)
{
    int n = 0;
    const GdiRgnRect* cr = gdi32_clip_rects(dc, &n);
    if (n < 0)
        return 1;
    return GdiRgnPtIn(cr, n, x, y);
}

static int gdi32_clip_rect_visible(HDC dc, INT l, INT t, INT r, INT b)
{
    int n = 0;
    const GdiRgnRect* cr = gdi32_clip_rects(dc, &n);
    if (n < 0)
        return 1;
    GdiRgnRect q;
    q.left = l;
    q.top = t;
    q.right = r;
    q.bottom = b;
    if (!GdiRgnNormRect(&q))
        return 0;
    return GdiRgnRectIn(cr, n, &q);
}

/* SelectClipRgn — set (a COPY of) the region as the DC's clip; a
 * NULL region resets to "no clip". Returns the resulting clip
 * complexity. */
__declspec(dllexport) INT SelectClipRgn(HDC dc, HRGN hrgn)
{
    if (!dc)
        return RGN_ERROR;
    if (!hrgn)
    {
        gdi32_clip_release(dc); /* NULL = reset to no clip */
        return RGN_SIMPLEREGION;
    }
    GdiRegion* rg = gdi32_rgn_resolve(hrgn);
    if (!rg)
        return RGN_ERROR;
    GdiRectList res;
    gdi32_rl_init(&res);
    if (!gdi32_rl_assign(&res, gdi32_rl_cdata(&rg->list), rg->list.count))
        return RGN_ERROR;
    return gdi32_clip_install(dc, &res);
}

/* ExtSelectClipRgn — combine a region with the DC's current clip
 * (device surface when none is set) per the RGN_* mode. Exact. */
__declspec(dllexport) INT ExtSelectClipRgn(HDC dc, HRGN hrgn, INT mode)
{
    if (!dc)
        return RGN_ERROR;
    if (!hrgn)
    {
        /* A NULL region is only legal with RGN_COPY (full reset). */
        if (mode != RGN_COPY)
            return RGN_ERROR;
        gdi32_clip_release(dc);
        return RGN_SIMPLEREGION;
    }
    if (mode == RGN_COPY)
        return SelectClipRgn(dc, hrgn);
    GdiRegion* rg = gdi32_rgn_resolve(hrgn);
    if (!rg)
        return RGN_ERROR;
    if (mode != RGN_AND && mode != RGN_OR && mode != RGN_XOR && mode != RGN_DIFF)
        return RGN_ERROR;

    GdiRgnRect dev;
    int bn = 0;
    const GdiRgnRect* base = gdi32_clip_base_rects(gdi32_clip_find(dc), &dev, &bn);
    GdiRectList res;
    gdi32_rl_init(&res);
    if (!gdi32_rl_combine(&res, base, bn, gdi32_rl_cdata(&rg->list), rg->list.count, mode))
        return RGN_ERROR;
    return gdi32_clip_install(dc, &res);
}

/* GetClipRgn — copy the DC's clip into `hrgn`. Returns 0 if the DC
 * has no clip region, 1 on success, -1 on a bad handle or when the
 * copy's storage cannot be allocated. */
__declspec(dllexport) INT GetClipRgn(HDC dc, HRGN hrgn)
{
    GdiRegion* rg = gdi32_rgn_resolve(hrgn);
    if (!dc || !rg)
        return -1;
    GdiDcClip* s = gdi32_clip_find(dc);
    if (!s)
        return 0;
    if (!gdi32_rl_assign(&rg->list, gdi32_rl_cdata(&s->list), s->list.count))
        return -1;
    return 1;
}

/* OffsetClipRgn — translate the DC's clip region. */
__declspec(dllexport) INT OffsetClipRgn(HDC dc, INT dx, INT dy)
{
    if (!dc)
        return RGN_ERROR;
    GdiDcClip* s = gdi32_clip_find(dc);
    if (!s)
        return RGN_SIMPLEREGION; /* no clip — whole surface, unmoved */
    GdiRgnOffset(gdi32_rl_data(&s->list), s->list.count, dx, dy);
    return gdi32_rl_complexity(&s->list);
}

/* IntersectClipRect — shrink the clip to its intersection with the
 * rect. With no clip set, the clip becomes rect ∩ device surface. */
__declspec(dllexport) INT IntersectClipRect(HDC dc, INT l, INT t, INT r, INT b)
{
    if (!dc)
        return RGN_ERROR;
    GdiRgnRect dev;
    int bn = 0;
    const GdiRgnRect* base = gdi32_clip_base_rects(gdi32_clip_find(dc), &dev, &bn);
    GdiRgnRect q;
    q.left = l;
    q.top = t;
    q.right = r;
    q.bottom = b;
    /* A degenerate rect intersects to the EMPTY clip. */
    const int qn = GdiRgnNormRect(&q) ? 1 : 0;
    GdiRectList res;
    gdi32_rl_init(&res);
    if (!gdi32_rl_combine(&res, base, bn, &q, qn, GDI_RL_OP_AND))
        return RGN_ERROR;
    return gdi32_clip_install(dc, &res);
}

/* ExcludeClipRect — remove the rect from the clip. With no clip
 * set, the clip becomes device surface \ rect. Exact: a hole punched
 * in N rects is stored as however many bands it takes. */
__declspec(dllexport) INT ExcludeClipRect(HDC dc, INT l, INT t, INT r, INT b)
{
    if (!dc)
        return RGN_ERROR;
    GdiDcClip* existing = gdi32_clip_find(dc);
    GdiRgnRect q;
    q.left = l;
    q.top = t;
    q.right = r;
    q.bottom = b;
    if (!GdiRgnNormRect(&q))
    {
        /* Empty rect excludes nothing. */
        if (existing)
            return gdi32_rl_complexity(&existing->list);
        return RGN_SIMPLEREGION;
    }
    GdiRgnRect dev;
    int bn = 0;
    const GdiRgnRect* base = gdi32_clip_base_rects(existing, &dev, &bn);
    GdiRectList res;
    gdi32_rl_init(&res);
    if (!gdi32_rl_combine(&res, base, bn, &q, 1, GDI_RL_OP_DIFF))
        return RGN_ERROR;
    return gdi32_clip_install(dc, &res);
}

/* GetClipBox — bounding box of the DC's clip (device surface when
 * no clip is set). Returns the clip complexity. */
__declspec(dllexport) INT GetClipBox(HDC dc, RECT* r)
{
    if (!r)
        return RGN_ERROR;
    GdiDcClip* s = gdi32_clip_find(dc);
    GdiRgnRect dev;
    int n = 0;
    const GdiRgnRect* rects = gdi32_clip_base_rects(s, &dev, &n);
    GdiRgnRect box;
    GdiRgnBBox(rects, n, &box);
    r->left = box.left;
    r->top = box.top;
    r->right = box.right;
    r->bottom = box.bottom;
    if (!s)
        return RGN_SIMPLEREGION;
    return gdi32_rl_complexity(&s->list);
}

/* PtVisible / RectVisible — visibility against the DC's clip
 * (device surface when no clip is set). */
__declspec(dllexport) BOOL PtVisible(HDC dc, INT x, INT y)
{
    GdiRgnRect dev;
    int n = 0;
    const GdiRgnRect* rects = gdi32_clip_base_rects(gdi32_clip_find(dc), &dev, &n);
    return GdiRgnPtIn(rects, n, x, y) ? 1 : 0;
}

__declspec(dllexport) BOOL RectVisible(HDC dc, const RECT* prc)
{
    if (!prc)
        return 0;
    GdiRgnRect dev;
    int n = 0;
    const GdiRgnRect* rects = gdi32_clip_base_rects(gdi32_clip_find(dc), &dev, &n);
    GdiRgnRect q;
    q.left = prc->left;
    q.top = prc->top;
    q.right = prc->right;
    q.bottom = prc->bottom;
    if (!GdiRgnNormRect(&q))
        return 0;
    return GdiRgnRectIn(rects, n, &q) ? 1 : 0;
}

/* PathToRegion -- convert the closed path into a region: the exact
 * union of every subpath's bounding box (one box per subpath, however
 * many subpaths there are). Consumes the path (matching GDI). NULL
 * when there is no closed path, or a region slot / rect storage
 * cannot be had. */
__declspec(dllexport) HRGN PathToRegion(HDC dc)
{
    GdiPath* p = gdi32_path_find(dc);
    if (!p || !p->closed || p->sub_count == 0)
    {
        if (p)
            (void)gdi32_path_discard(p);
        return (HRGN)0;
    }

    if (!gdi32_path_flatten_in_place(p))
    {
        (void)gdi32_path_discard(p);
        return (HRGN)0;
    }

    GdiRectList boxes;
    gdi32_rl_init(&boxes);
    int ok = 1;
    for (INT s = 0; s < p->sub_count && ok; ++s)
    {
        INT start = p->sub_start[s];
        INT end = (s + 1 < p->sub_count) ? p->sub_start[s + 1] : p->pt_count;
        if (end <= start)
            continue;
        INT minx = p->pts_x[start], maxx = minx;
        INT miny = p->pts_y[start], maxy = miny;
        for (INT i = start + 1; i < end; ++i)
        {
            if (p->pts_x[i] < minx)
                minx = p->pts_x[i];
            if (p->pts_x[i] > maxx)
                maxx = p->pts_x[i];
            if (p->pts_y[i] < miny)
                miny = p->pts_y[i];
            if (p->pts_y[i] > maxy)
                maxy = p->pts_y[i];
        }
        if (maxx > minx && maxy > miny)
            ok = gdi32_rl_push(&boxes, minx, miny, maxx, maxy);
    }

    /* Consume the path whatever happens next. */
    (void)gdi32_path_discard(p);

    HRGN out = (HRGN)0;
    if (ok)
    {
        unsigned idx;
        GdiRegion* rg = gdi32_rgn_alloc(&idx);
        if (rg)
        {
            /* The boxes may overlap; OR with nothing unions and
             * canonicalises them. */
            if (gdi32_rl_combine(&rg->list, gdi32_rl_cdata(&boxes), boxes.count, (const GdiRgnRect*)0, 0, GDI_RL_OP_OR))
                out = gdi32_rgn_handle(idx);
            else
                rg->used = 0;
        }
    }
    gdi32_rl_clear(&boxes);
    return out;
}

__declspec(dllexport) int StartDocW(HDC hdc, const void* lpdi)
{
    (void)hdc;
    (void)lpdi;
    return 1;
}

__declspec(dllexport) int EndDoc(HDC hdc)
{
    (void)hdc;
    return 1;
}

__declspec(dllexport) int StartPage(HDC hdc)
{
    (void)hdc;
    return 1;
}

__declspec(dllexport) int EndPage(HDC hdc)
{
    (void)hdc;
    return 1;
}

/* --- Device context, text face, coordinate & gamma helpers --- */

__declspec(dllexport) HDC CreateDCA(const char* driver, const char* device, const char* port, const void* devmode)
{
    (void)driver;
    (void)device;
    (void)port;
    (void)devmode;
    HDC dc = CreateCompatibleDC((HDC)0);
    if (dc)
        return dc;
    return gdi32_hdc_from_hwnd((HANDLE)1);
}

__declspec(dllexport) HDC CreateDCW(const wchar_t16* driver, const wchar_t16* device, const wchar_t16* port,
                                    const void* devmode)
{
    (void)driver;
    (void)device;
    (void)port;
    (void)devmode;
    return CreateDCA((const char*)0, (const char*)0, (const char*)0, devmode);
}

__declspec(dllexport) BOOL DPtoLP(HDC dc, void* pts, INT count)
{
    (void)dc;
    (void)pts;
    (void)count;
    return 1;
}

__declspec(dllexport) BOOL LPtoDP(HDC dc, void* pts, INT count)
{
    (void)dc;
    (void)pts;
    (void)count;
    return 1;
}

__declspec(dllexport) INT GetTextFaceA(HDC dc, INT c, char* name)
{
    (void)dc;
    static const char kFace[] = "Liberation Sans";
    const INT len = 15;
    if (!name || c <= 0)
        return len + 1;
    INT n = (c - 1 < len) ? (c - 1) : len;
    for (INT i = 0; i < n; ++i)
        name[i] = kFace[i];
    name[n] = '\0';
    return n + 1;
}

__declspec(dllexport) INT GetTextFaceW(HDC dc, INT c, wchar_t16* name)
{
    (void)dc;
    static const char kFace[] = "Liberation Sans";
    const INT len = 15;
    if (!name || c <= 0)
        return len + 1;
    INT n = (c - 1 < len) ? (c - 1) : len;
    for (INT i = 0; i < n; ++i)
        name[i] = (wchar_t16)(unsigned char)kFace[i];
    name[n] = 0;
    return n + 1;
}

__declspec(dllexport) BOOL GetDeviceGammaRamp(HDC dc, void* ramp)
{
    (void)dc;
    if (!ramp)
        return 0;
    unsigned short* r = (unsigned short*)ramp;
    for (int ch = 0; ch < 3; ++ch)
    {
        for (int i = 0; i < 256; ++i)
            r[ch * 256 + i] = (unsigned short)(i * 257);
    }
    return 1;
}

__declspec(dllexport) BOOL SetDeviceGammaRamp(HDC dc, const void* ramp)
{
    (void)dc;
    (void)ramp;
    return 1;
}

/* --- WGL / OpenGL pixel-format plumbing & SwapBuffers --- */

#define GDI32_PFD_DOUBLEBUFFER 0x00000001u
#define GDI32_PFD_DRAW_TO_WINDOW 0x00000004u
#define GDI32_PFD_SUPPORT_OPENGL 0x00000020u
#define GDI32_PFD_DOUBLEBUFFER_DONTCARE 0x40000000u
#define GDI32_PFD_TYPE_RGBA 0u
#define GDI32_PFD_MAIN_PLANE 0u
#define GDI32_PFD_FORMAT_COUNT 2

typedef struct
{
    unsigned short nSize;
    unsigned short nVersion;
    DWORD dwFlags;
    unsigned char iPixelType;
    unsigned char cColorBits;
    unsigned char cRedBits;
    unsigned char cRedShift;
    unsigned char cGreenBits;
    unsigned char cGreenShift;
    unsigned char cBlueBits;
    unsigned char cBlueShift;
    unsigned char cAlphaBits;
    unsigned char cAlphaShift;
    unsigned char cAccumBits;
    unsigned char cAccumRedBits;
    unsigned char cAccumGreenBits;
    unsigned char cAccumBlueBits;
    unsigned char cAccumAlphaBits;
    unsigned char cDepthBits;
    unsigned char cStencilBits;
    unsigned char cAuxBuffers;
    unsigned char iLayerType;
    unsigned char bReserved;
    DWORD dwLayerMask;
    DWORD dwVisibleMask;
    DWORD dwDamageMask;
} GDI32_PIXELFORMATDESCRIPTOR;

_Static_assert(sizeof(GDI32_PIXELFORMATDESCRIPTOR) == 40, "PIXELFORMATDESCRIPTOR must be 40 bytes");

#define GDI32_PFD_SLOTS 32

typedef struct
{
    unsigned long long key; /* raw HWND (or HDC if untagged); 0 == free */
    INT format;
} Gdi32DcPixelFormat;

static Gdi32DcPixelFormat g_pfd_table[GDI32_PFD_SLOTS];
static unsigned g_pfd_evict_cursor = 0;

static unsigned long long gdi32_pfd_key(HDC dc)
{
    if (!dc)
        return 0;
    HANDLE hwnd = gdi32_hwnd_from_hdc(dc);
    return hwnd ? (unsigned long long)hwnd : (unsigned long long)dc;
}

static void gdi32_fill_pfd(INT format, GDI32_PIXELFORMATDESCRIPTOR* out)
{
    unsigned char* raw = (unsigned char*)out;
    for (unsigned i = 0; i < sizeof(*out); ++i)
        raw[i] = 0;
    out->nSize = (unsigned short)sizeof(*out);
    out->nVersion = 1;
    out->dwFlags = GDI32_PFD_DRAW_TO_WINDOW | GDI32_PFD_SUPPORT_OPENGL;
    if (format == 1)
        out->dwFlags |= GDI32_PFD_DOUBLEBUFFER;
    out->iPixelType = GDI32_PFD_TYPE_RGBA;
    out->cColorBits = 32;
    out->cRedBits = 8;
    out->cRedShift = 16;
    out->cGreenBits = 8;
    out->cGreenShift = 8;
    out->cBlueBits = 8;
    out->cBlueShift = 0;
    out->cAlphaBits = 8;
    out->cAlphaShift = 24;
    out->cDepthBits = 24;
    out->cStencilBits = 8;
    out->iLayerType = GDI32_PFD_MAIN_PLANE;
}

__declspec(dllexport) INT ChoosePixelFormat(HDC dc, const void* ppfd)
{
    if (!dc || !ppfd)
        return 0;
    const GDI32_PIXELFORMATDESCRIPTOR* req = (const GDI32_PIXELFORMATDESCRIPTOR*)ppfd;
    if ((req->dwFlags & GDI32_PFD_DOUBLEBUFFER) == 0u && (req->dwFlags & GDI32_PFD_DOUBLEBUFFER_DONTCARE) == 0u)
        return 2;
    return 1;
}

__declspec(dllexport) INT DescribePixelFormat(HDC dc, INT iPixelFormat, UINT nBytes, void* ppfd)
{
    (void)dc;
    if (!ppfd)
        return GDI32_PFD_FORMAT_COUNT;
    if (iPixelFormat < 1 || iPixelFormat > GDI32_PFD_FORMAT_COUNT)
        return 0;
    if (nBytes < sizeof(GDI32_PIXELFORMATDESCRIPTOR))
        return 0;
    gdi32_fill_pfd(iPixelFormat, (GDI32_PIXELFORMATDESCRIPTOR*)ppfd);
    return GDI32_PFD_FORMAT_COUNT;
}

__declspec(dllexport) INT GetPixelFormat(HDC dc)
{
    unsigned long long key = gdi32_pfd_key(dc);
    if (!key)
        return 0;
    for (int i = 0; i < GDI32_PFD_SLOTS; ++i)
    {
        if (g_pfd_table[i].key == key)
            return g_pfd_table[i].format;
    }
    return 0;
}

__declspec(dllexport) BOOL SetPixelFormat(HDC dc, INT format, const void* ppfd)
{
    (void)ppfd;
    unsigned long long key = gdi32_pfd_key(dc);
    if (!key || format < 1 || format > GDI32_PFD_FORMAT_COUNT)
        return 0;
    int empty = -1;
    for (int i = 0; i < GDI32_PFD_SLOTS; ++i)
    {
        if (g_pfd_table[i].key == key)
        {
            g_pfd_table[i].format = format;
            return 1;
        }
        if (empty < 0 && g_pfd_table[i].key == 0)
            empty = i;
    }
    if (empty < 0)
    {
        empty = (int)(g_pfd_evict_cursor % GDI32_PFD_SLOTS);
        ++g_pfd_evict_cursor;
    }
    g_pfd_table[empty].key = key;
    g_pfd_table[empty].format = format;
    return 1;
}

#define SYS_DLL_BASE_BY_NAME 172

typedef BOOL (*gdi32_wgl_swap_fn)(HDC);
static gdi32_wgl_swap_fn g_wgl_swap_buffers = (gdi32_wgl_swap_fn)0;

static int gdi32_streq(const char* a, const char* b)
{
    if (!a || !b)
        return 0;
    while (*a && *b)
    {
        if (*a != *b)
            return 0;
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

static void* gdi32_pe_find_export(const unsigned char* base, const char* want_name)
{
    if (!base || base[0] != 'M' || base[1] != 'Z')
        return (void*)0;
    unsigned e_lfanew = gdi32_rd32(base + 0x3Cu);
    if (e_lfanew < 0x40u || e_lfanew > 0x1000u)
        return (void*)0;
    const unsigned char* nt = base + e_lfanew;
    if (nt[0] != 'P' || nt[1] != 'E' || nt[2] != 0 || nt[3] != 0)
        return (void*)0;
    const unsigned char* opt = nt + 24u;
    unsigned magic = gdi32_rd16(opt);
    unsigned dd_off = (magic == 0x20Bu) ? 112u : ((magic == 0x10Bu) ? 96u : 0u);
    if (dd_off == 0u)
        return (void*)0;
    unsigned exp_rva = gdi32_rd32(opt + dd_off);
    unsigned exp_sz = gdi32_rd32(opt + dd_off + 4u);
    if (exp_rva == 0u || exp_sz < 40u)
        return (void*)0;
    const unsigned char* exp = base + exp_rva;
    unsigned num_names = gdi32_rd32(exp + 24u);
    unsigned addr_fns = gdi32_rd32(exp + 28u);
    unsigned addr_names = gdi32_rd32(exp + 32u);
    unsigned addr_ords = gdi32_rd32(exp + 36u);
    if (num_names > 4096u || addr_fns == 0u || addr_names == 0u || addr_ords == 0u)
        return (void*)0;
    for (unsigned i = 0; i < num_names; ++i)
    {
        unsigned name_rva = gdi32_rd32(base + addr_names + i * 4u);
        if (name_rva != 0u && gdi32_streq((const char*)(base + name_rva), want_name))
        {
            unsigned ord_idx = gdi32_rd16(base + addr_ords + i * 2u);
            unsigned fn_rva = gdi32_rd32(base + addr_fns + ord_idx * 4u);
            if (fn_rva != 0u)
                return (void*)(base + fn_rva);
        }
    }
    return (void*)0;
}

__declspec(dllexport) BOOL SwapBuffers(HDC dc)
{
    if (!g_wgl_swap_buffers)
    {
        static const char kOpengl32[] = "opengl32.dll";
        long long base = gdi32_syscall2(SYS_DLL_BASE_BY_NAME, (long long)(unsigned long long)kOpengl32, 12);
        if (base != 0)
        {
            void* fn = gdi32_pe_find_export((const unsigned char*)(unsigned long long)base, "wglSwapBuffers");
            if (fn)
                g_wgl_swap_buffers = (gdi32_wgl_swap_fn)fn;
        }
    }
    if (g_wgl_swap_buffers)
        return g_wgl_swap_buffers(dc);
    return dc ? 1 : 0;
}

static INT gdi32_stretch_dibits_band(HDC dc, INT xDest, INT yDest, INT DestWidth, INT DestHeight, INT xSrc, INT ySrc,
                                     INT SrcWidth, INT SrcHeight, UINT start_scan, UINT scan_lines, int use_band,
                                     const void* lpBits, const void* lpbmi, UINT iUsage, DWORD rop)
{
    (void)iUsage;
    (void)rop;
    if (!dc || !lpBits || !lpbmi || SrcWidth <= 0 || SrcHeight <= 0 || DestWidth <= 0 || DestHeight <= 0)
        return 0;
    int bi_w = 0;
    int bi_h_raw = 0;
    unsigned bpp = 0u;
    unsigned fmt_flags = 0u;
    if (!gdi32_dib_header(lpbmi, &bi_w, &bi_h_raw, &bpp, &fmt_flags))
        return 0;
    int top_down = (bi_h_raw < 0);
    INT bi_h = top_down ? -bi_h_raw : bi_h_raw;
    UINT band_start = 0u;
    UINT band_lines = (UINT)bi_h;
    if (use_band)
    {
        if (!gdi32_dib_band_clamp(bi_h, start_scan, scan_lines, &band_start, &band_lines))
            return 0;
    }
    HANDLE hwnd = gdi32_hwnd_from_hdc(dc);
    if (!hwnd)
        return use_band ? (INT)band_lines : SrcHeight;
    INT dw = DestWidth > 2048 ? 2048 : DestWidth;
    INT dh = DestHeight > 2048 ? 2048 : DestHeight;

    /* Find the vertical destination slice [dy_first, dy_last] covered by the
     * supplied scanline band so partial-band SetDIBitsToDevice never clobbers
     * rows outside [band_start, band_start + band_lines). */
    INT dy_first = dh;
    INT dy_last = -1;
    for (INT dy = 0; dy < dh; ++dy)
    {
        INT sy_rel = ySrc + (INT)(((long long)dy * (long long)SrcHeight) / (long long)dh);
        if (sy_rel < 0 || sy_rel >= bi_h)
            continue;
        UINT band_row = 0u;
        if (gdi32_dib_band_row_index(top_down, bi_h, sy_rel, band_start, band_lines, &band_row))
        {
            if (dy < dy_first)
                dy_first = dy;
            if (dy > dy_last)
                dy_last = dy;
        }
    }
    if (dy_last < dy_first)
        return 0;

    const INT out_h = dy_last - dy_first + 1;
    unsigned long long bytes = (unsigned long long)(unsigned int)dw * (unsigned long long)(unsigned int)out_h * 4ULL;
    long long buf_addr =
        gdi32_syscall4(SYS_VIRTUAL_ALLOC, (long long)bytes, (long long)(GDI_MEM_RESERVE | GDI_MEM_COMMIT),
                       (long long)GDI_PAGE_READWRITE, 0);
    if (!buf_addr)
        return 0;
    DWORD* dst = (DWORD*)(unsigned long long)buf_addr;
    const unsigned char* src = (const unsigned char*)lpBits;
    unsigned long long src_stride = (unsigned long long)gdi32_dib_stride(bi_w, bpp);
    for (INT dy = dy_first; dy <= dy_last; ++dy)
    {
        INT sy_rel = ySrc + (INT)(((long long)dy * (long long)SrcHeight) / (long long)dh);
        if (sy_rel < 0)
            sy_rel = 0;
        else if (sy_rel >= bi_h)
            sy_rel = bi_h - 1;
        UINT band_row = 0u;
        if (!gdi32_dib_band_row_index(top_down, bi_h, sy_rel, band_start, band_lines, &band_row))
            continue;
        const unsigned char* srow = src + (unsigned long long)band_row * src_stride;
        DWORD* drow = dst + (unsigned long long)(unsigned int)(dy - dy_first) * (unsigned long long)(unsigned int)dw;
        for (INT dx = 0; dx < dw; ++dx)
        {
            INT sx = xSrc + (INT)(((long long)dx * (long long)SrcWidth) / (long long)dw);
            if (sx < 0)
                sx = 0;
            else if (sx >= bi_w)
                sx = bi_w - 1;
            if (bpp == 32u)
            {
                const unsigned char* p = srow + (unsigned long long)(unsigned int)sx * 4ULL;
                DWORD px = ((DWORD)p[0]) | ((DWORD)p[1] << 8) | ((DWORD)p[2] << 16) | 0xFF000000u;
                drow[dx] = px;
            }
            else if (bpp == 24u)
            {
                const unsigned char* p = srow + (unsigned long long)(unsigned int)sx * 3ULL;
                DWORD px = ((DWORD)p[0]) | ((DWORD)p[1] << 8) | ((DWORD)p[2] << 16) | 0xFF000000u;
                drow[dx] = px;
            }
            else
            {
                const unsigned char* p = srow + (unsigned long long)(unsigned int)sx * 2ULL;
                unsigned v = (unsigned)p[0] | ((unsigned)p[1] << 8);
                unsigned r, g, b;
                if (fmt_flags & GDI32_DIB_FMT_RGB565)
                {
                    unsigned r5 = (v >> 11) & 0x1Fu;
                    unsigned g6 = (v >> 5) & 0x3Fu;
                    unsigned b5 = v & 0x1Fu;
                    r = (r5 << 3) | (r5 >> 2);
                    g = (g6 << 2) | (g6 >> 4);
                    b = (b5 << 3) | (b5 >> 2);
                }
                else
                {
                    unsigned r5 = (v >> 10) & 0x1Fu;
                    unsigned g5 = (v >> 5) & 0x1Fu;
                    unsigned b5 = v & 0x1Fu;
                    r = (r5 << 3) | (r5 >> 2);
                    g = (g5 << 3) | (g5 >> 2);
                    b = (b5 << 3) | (b5 >> 2);
                }
                drow[dx] = (DWORD)(b | (g << 8) | (r << 16) | 0xFF000000u);
            }
        }
    }
    (void)gdi32_syscall6(102 /* SYS_GDI_BITBLT */, (long long)(unsigned long long)hwnd, (long long)xDest,
                         (long long)(yDest + dy_first), (long long)dw, (long long)out_h, buf_addr);
    (void)gdi32_syscall3(SYS_VIRTUAL_FREE, buf_addr, 0, (long long)GDI_MEM_RELEASE);
    return use_band ? out_h : SrcHeight;
}

__declspec(dllexport) INT StretchDIBits(HDC dc, INT xDest, INT yDest, INT DestWidth, INT DestHeight, INT xSrc, INT ySrc,
                                        INT SrcWidth, INT SrcHeight, const void* lpBits, const void* lpbmi, UINT iUsage,
                                        DWORD rop)
{
    return gdi32_stretch_dibits_band(dc, xDest, yDest, DestWidth, DestHeight, xSrc, ySrc, SrcWidth, SrcHeight, 0u, 0u,
                                     0, lpBits, lpbmi, iUsage, rop);
}

__declspec(dllexport) INT SetDIBitsToDevice(HDC dc, INT xDest, INT yDest, DWORD w, DWORD h, INT xSrc, INT ySrc,
                                            UINT StartScan, UINT cLines, const void* lpvBits, const void* lpbmi,
                                            UINT ColorUse)
{
    if (cLines == 0u || w == 0u || h == 0u)
        return 0;
    return gdi32_stretch_dibits_band(dc, xDest, yDest, (INT)w, (INT)h, xSrc, ySrc, (INT)w, (INT)h, StartScan, cLines, 1,
                                     lpvBits, lpbmi, ColorUse, 0x00CC0020u);
}

__declspec(dllexport) HRGN CreatePolygonRgn(const void* pptl, INT cPoint, INT iMode)
{
    (void)iMode;
    if (!pptl || cPoint <= 0)
        return CreateRectRgn(0, 0, 0, 0);
    const POINT* pts = (const POINT*)pptl;
    INT min_x = pts[0].x, max_x = pts[0].x;
    INT min_y = pts[0].y, max_y = pts[0].y;
    for (INT i = 1; i < cPoint; ++i)
    {
        if (pts[i].x < min_x)
            min_x = pts[i].x;
        if (pts[i].x > max_x)
            max_x = pts[i].x;
        if (pts[i].y < min_y)
            min_y = pts[i].y;
        if (pts[i].y > max_y)
            max_y = pts[i].y;
    }
    return CreateRectRgn(min_x, min_y, max_x, max_y);
}
#endif /* !DUETOS_WAVE25_HOST_TEST */

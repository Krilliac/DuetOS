/*
 * userland/libs/gdi32/gdi_ext_abi.h
 *
 * C mirror of kernel/subsystems/win32/gdi_ext_abi.h: the SYS_GDI_EXT
 * wire format shared by gdi32.dll (PE32+) and gdi32_32 (PE32).
 *
 *   rdi = operation (DUET_GDI_EXT_OP_*)
 *   rsi = HWND of the window DC
 *   rdx = pointer to the operation's argument block
 *   r10 = sizeof that block
 *   rax = 1 / 0; GET_PIXEL returns the COLORREF or 0xFFFFFFFF
 *
 * Every block is fixed-width with pointers carried as 64-bit fields,
 * so both pointer sizes produce the same bytes. A 32-bit caller zero-
 * extends its pointers. tests/host/test_gdi_ext_abi.cpp pins this
 * file against the kernel header.
 *
 * Coordinates are client-local device pixels. Solid colours are
 * COLORREFs (0x00BBGGRR). Pattern tiles and blit sources are
 * 0x00RRGGBB pixels, row-major; a pattern pixel with any of bits
 * 24..31 set is transparent (DUET_GDI_EXT_PAT_SKIP).
 */

#ifndef DUETOS_GDI_EXT_ABI_H
#define DUETOS_GDI_EXT_ABI_H

/* The syscall: SYS_GDI_EXT = 241 (kernel/syscall/syscall.h; pinned by
 * tools/test/check-syscall-numbers.py). */
#define DUET_GDI_EXT_SYSCALL_NR 241

#define DUET_GDI_EXT_OP_SET_CLIP 1u
#define DUET_GDI_EXT_OP_FILL_SHAPE 2u
#define DUET_GDI_EXT_OP_STROKE 3u
#define DUET_GDI_EXT_OP_BLIT_ROP 4u
#define DUET_GDI_EXT_OP_TEXT 5u
#define DUET_GDI_EXT_OP_GET_PIXEL 6u

#define DUET_GDI_EXT_SHAPE_RECT 0u
#define DUET_GDI_EXT_SHAPE_ELLIPSE 1u
#define DUET_GDI_EXT_SHAPE_POLYGON 2u
#define DUET_GDI_EXT_FILL_ALTERNATE 1u
#define DUET_GDI_EXT_FILL_WINDING 2u

#define DUET_GDI_EXT_STROKE_POLYLINE 0u
#define DUET_GDI_EXT_STROKE_CLOSED 1u
#define DUET_GDI_EXT_STROKE_ELLIPSE 2u
#define DUET_GDI_EXT_CAP_ROUND 0u
#define DUET_GDI_EXT_CAP_SQUARE 1u
#define DUET_GDI_EXT_CAP_FLAT 2u
#define DUET_GDI_EXT_JOIN_ROUND 0u
#define DUET_GDI_EXT_JOIN_BEVEL 1u
#define DUET_GDI_EXT_JOIN_MITER 2u
#define DUET_GDI_EXT_MAX_DASH_RUNS 8

#define DUET_GDI_EXT_TEXT_OPAQUE 1u
#define DUET_GDI_EXT_TEXT_UNDERLINE 2u
#define DUET_GDI_EXT_TEXT_STRIKEOUT 4u
#define DUET_GDI_EXT_TEXT_MAX_LEN 1024u

/* Kernel-side bounds (kernel/drivers/video/widget.h). */
#define DUET_GDI_EXT_MAX_CLIP_RECTS 1024
#define DUET_GDI_EXT_MAX_POINTS 4096
#define DUET_GDI_EXT_MAX_CONTOURS 256
#define DUET_GDI_EXT_MAX_PATTERN_SIDE 64
#define DUET_GDI_EXT_MAX_PEN_WIDTH 1024
#define DUET_GDI_EXT_MAX_BLIT_PIXELS (64u * 1024u)
#define DUET_GDI_EXT_COORD_LIMIT 16384

#define DUET_GDI_EXT_PAT_SKIP 0xFF000000u

typedef struct
{
    int left;
    int top;
    int right;
    int bottom;
} DuetGdiExtRect;

typedef struct
{
    int x;
    int y;
} DuetGdiExtPoint;

typedef struct
{
    unsigned long long rects; /* DuetGdiExtRect[count], YX-banded */
    unsigned int count;
    unsigned int enabled;
} DuetGdiExtSetClip;

typedef struct
{
    unsigned long long pts;     /* DuetGdiExtPoint[npts] */
    unsigned long long counts;  /* unsigned int[ncontours] */
    unsigned long long pattern; /* unsigned int[pat_w * pat_h], or 0 for a solid brush */
    unsigned int shape;
    unsigned int rop2;
    unsigned int fill_mode;
    int x;
    int y;
    int w;
    int h;
    unsigned int colorref;
    unsigned int pat_w;
    unsigned int pat_h;
    int org_x;
    int org_y;
    unsigned int ncontours;
    unsigned int npts;
} DuetGdiExtFillShape;

typedef struct
{
    unsigned long long pts;
    unsigned int shape;
    unsigned int rop2;
    unsigned int inside;
    int x;
    int y;
    int w;
    int h;
    unsigned int colorref;
    unsigned int width;
    unsigned int cap;
    unsigned int join;
    unsigned int gap_colorref;
    unsigned int gap_opaque;
    unsigned int phase;
    unsigned int dash_count;
    unsigned int dash[DUET_GDI_EXT_MAX_DASH_RUNS];
    unsigned int npts;
} DuetGdiExtStroke;

typedef struct
{
    unsigned long long pixels;
    unsigned long long pattern;
    int x;
    int y;
    unsigned int w;
    unsigned int h;
    unsigned int rop3; /* a Win32 code such as SRCCOPY 0x00CC0020: the operation is bits 16-23 */
    unsigned int colorref;
    unsigned int pat_w;
    unsigned int pat_h;
    int org_x;
    int org_y;
} DuetGdiExtBlitRop;

typedef struct
{
    unsigned long long text;
    unsigned long long hfont;
    int x;
    int y;
    unsigned int len;
    unsigned int colorref;
    unsigned int bk_colorref;
    unsigned int flags;
    unsigned int cell_w;
    unsigned int cell_h;
    int escapement;
    unsigned int rop2;
} DuetGdiExtText;

typedef struct
{
    int x;
    int y;
} DuetGdiExtGetPixel;

#endif /* DUETOS_GDI_EXT_ABI_H */

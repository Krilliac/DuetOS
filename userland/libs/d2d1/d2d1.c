/*
 * userland/libs/d2d1/d2d1.c — DuetOS Direct2D (Wave 22 Ring-3 Kernel Bridge).
 *
 * Backs ID2D1HwndRenderTarget with kernel `SYS_D2D_CALL` (237) over the
 * Wave 20/21 freestanding D2D rasterizer, command-list validator/executor,
 * and format blit engine for targets <= 256x256, with graceful software
 * fallback into DxBackBuffer when a target exceeds the kernel BSS cap or
 * when the kernel target pool is full.
 *
 * Exports:
 *   D2D1CreateFactory
 *
 * Build: tools/build/build-stub-dll.sh (base 0x102C0000).
 */

#include "../dx_shared.h"
#include "../dx_raster.h"

/* ---------------------------------------------------------------- *
 * SYS_D2D_CALL (237) ABI mirror (kernel/subsystems/graphics/d2d_syscall.h)
 * ---------------------------------------------------------------- */

#define SYS_D2D_CALL 237

#define D2D_OP_CREATE_TARGET 1ULL
#define D2D_OP_DESTROY_TARGET 2ULL
#define D2D_OP_EXECUTE_BATCH 3ULL
#define D2D_OP_READ_PIXELS 4ULL

#define D2D_MAX_KERNEL_W 256u
#define D2D_MAX_KERNEL_H 256u
#define D2D_MAX_BATCH_CMDS 62u
#define D2D_MAX_TEXT_POOL 1024u
#define D2D_MAX_TEXT_CHARS 256u
#define D2D_MAX_CLIP_DEPTH 16u

#define D2D_WIRE_CLEAR 0u
#define D2D_WIRE_PUSH_CLIP 1u
#define D2D_WIRE_POP_CLIP 2u
#define D2D_WIRE_FILL_RECT 3u
#define D2D_WIRE_FILL_ROUNDED_RECT 4u
#define D2D_WIRE_DRAW_LINE 5u
#define D2D_WIRE_DRAW_TEXT 6u

#define D2D_WIRE_FLAG_MONOSPACE (1u << 0u)
#define D2D_WIRE_FLAG_ALIGN_SHIFT 1u

#define D2D_PIXFMT_BGRA8 0u

typedef struct D2dCreateTargetReqC
{
    UINT32 width;
    UINT32 height;
    UINT32 clear_argb;
    UINT32 flags;
    UINT64 out_handle;
    UINT32 out_stride;
    UINT32 reserved;
} D2dCreateTargetReqC;

typedef struct D2dDestroyTargetReqC
{
    UINT64 handle;
    UINT64 reserved;
} D2dDestroyTargetReqC;

typedef struct D2dWireCmdC
{
    UINT32 kind;
    UINT32 color0;
    UINT32 color1;
    UINT32 flags;
    INT p0;
    INT p1;
    INT p2;
    INT p3;
    INT p4;
    INT p5;
    INT grad_x0;
    INT grad_y0;
    INT grad_x1;
    INT grad_y1;
    UINT32 text_offset;
    UINT32 text_length;
} D2dWireCmdC;

typedef struct D2dExecuteBatchReqC
{
    UINT64 target_handle;
    UINT64 cmds_user_ptr;
    UINT64 text_user_ptr;
    UINT32 cmd_count;
    UINT32 text_bytes;
    UINT32 flags;
    UINT32 out_commands_executed;
    UINT32 out_glyphs_rendered;
    UINT32 out_validation_error;
    UINT64 out_pixels_blended;
    UINT64 reserved;
} D2dExecuteBatchReqC;

typedef struct D2dReadPixelsReqC
{
    UINT64 target_handle;
    UINT64 dst_user_ptr;
    UINT32 dst_format;
    UINT32 dst_stride_bytes;
    UINT32 dst_size_bytes;
    UINT32 flags;
    UINT32 out_width;
    UINT32 out_height;
    UINT32 out_bytes_written;
    UINT32 reserved;
} D2dReadPixelsReqC;

_Static_assert(sizeof(D2dCreateTargetReqC) == 32, "D2dCreateTargetReqC ABI size");
_Static_assert(sizeof(D2dDestroyTargetReqC) == 16, "D2dDestroyTargetReqC ABI size");
_Static_assert(sizeof(D2dWireCmdC) == 64, "D2dWireCmdC ABI size");
_Static_assert(sizeof(D2dExecuteBatchReqC) == 64, "D2dExecuteBatchReqC ABI size");
_Static_assert(sizeof(D2dReadPixelsReqC) == 48, "D2dReadPixelsReqC ABI size");

static inline long long d2d_sys_call(unsigned long long op, void* req, unsigned long long req_bytes)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)237) /* SYS_D2D_CALL */, "D"((long long)op),
                       "S"((long long)(unsigned long long)req), "d"((long long)req_bytes)
                     : "memory");
    return rv;
}

static inline INT d2d_f_to_fx(float v)
{
    if (v != v)
        return 0;
    if (v >= 32767.0f)
        return 2147418112;
    if (v <= -32767.0f)
        return -2147418112;
    return (INT)(v * 65536.0f);
}

static inline DWORD d2d_color_f_to_argb(float r, float g, float b, float a)
{
    if (r != r || r < 0.0f)
        r = 0.0f;
    else if (r > 1.0f)
        r = 1.0f;
    if (g != g || g < 0.0f)
        g = 0.0f;
    else if (g > 1.0f)
        g = 1.0f;
    if (b != b || b < 0.0f)
        b = 0.0f;
    else if (b > 1.0f)
        b = 1.0f;
    if (a != a || a < 0.0f)
        a = 0.0f;
    else if (a > 1.0f)
        a = 1.0f;
    BYTE br = (BYTE)(r * 255.0f + 0.5f);
    BYTE bg = (BYTE)(g * 255.0f + 0.5f);
    BYTE bb = (BYTE)(b * 255.0f + 0.5f);
    BYTE ba = (BYTE)(a * 255.0f + 0.5f);
    return ((DWORD)ba << 24) | ((DWORD)br << 16) | ((DWORD)bg << 8) | (DWORD)bb;
}

static int d2d_utf16_starts_ci(const WORD* ws, const char* ascii_prefix)
{
    if (!ws || !ascii_prefix)
        return 0;
    for (UINT i = 0u; ascii_prefix[i] != '\0'; ++i)
    {
        WORD c = ws[i];
        if (c == 0)
            return 0;
        if (c >= 'A' && c <= 'Z')
            c = (WORD)(c - 'A' + 'a');
        char p = ascii_prefix[i];
        if (p >= 'A' && p <= 'Z')
            p = (char)(p - 'A' + 'a');
        if (c != (WORD)(BYTE)p)
            return 0;
    }
    return 1;
}

static int d2d_family_is_monospace(const WORD* family)
{
    if (!family || family[0] == 0)
        return 0;
    return d2d_utf16_starts_ci(family, "consolas") || d2d_utf16_starts_ci(family, "courier") ||
           d2d_utf16_starts_ci(family, "lucida console") || d2d_utf16_starts_ci(family, "cascadia mono") ||
           d2d_utf16_starts_ci(family, "monospace");
}

static inline UINT32 d2d_win_align_to_kernel(UINT win_align)
{
    if (win_align == 1u)
        return 2u; /* Trailing */
    if (win_align == 2u)
        return 1u; /* Center */
    return 0u;     /* Leading */
}

/* IID_ID2D1Factory = {06152247-6f50-465a-9245-118bfd3b6007} */
static const DxGuid kIID_ID2D1Factory = {0x06152247, 0x6f50, 0x465a, {0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07}};

/* IID_ID2D1RoundedRectangleGeometry = {2cd906a3-12e2-11dc-9fed-001143a055f9} */
static const DxGuid kIID_ID2D1RoundedRectGeom = {
    0x2cd906a3, 0x12e2, 0x11dc, {0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9}};

/* ---------------------------------------------------------------- *
 * ID2D1SolidColorBrush — IUnknown(0..2) + ID2D1Resource(3) +       *
 *   ID2D1Brush(4..7) + ID2D1SolidColorBrush(8..9)                  *
 * ---------------------------------------------------------------- */

typedef struct D2dBrushImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    float r, g, b, a;
    float opacity;
    float xform[6];
} D2dBrushImpl;

static HRESULT brush_QueryInterface(D2dBrushImpl* self, REFIID riid, void** out)
{
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    self->refcount++;
    *out = self;
    return DX_S_OK;
}
static ULONG brush_AddRef(D2dBrushImpl* self)
{
    return ++self->refcount;
}
static ULONG brush_Release(D2dBrushImpl* self)
{
    if (--self->refcount == 0)
    {
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static void brush_SetOpacity(D2dBrushImpl* self, float opacity)
{
    if (!self)
        return;
    if (opacity != opacity || opacity < 0.0f)
        opacity = 0.0f;
    else if (opacity > 1.0f)
        opacity = 1.0f;
    self->opacity = opacity;
}
static void brush_SetTransform(D2dBrushImpl* self, const void* matrix)
{
    if (!self || !matrix)
        return;
    dx_memcpy(self->xform, matrix, 24);
}
static float brush_GetOpacity(D2dBrushImpl* self)
{
    return self ? self->opacity : 1.0f;
}
static void brush_GetTransform(D2dBrushImpl* self, void* out)
{
    if (!self || !out)
        return;
    dx_memcpy(out, self->xform, 24);
}
static void brush_SetColor(D2dBrushImpl* self, const void* color)
{
    if (!self || !color)
        return;
    const float* c = (const float*)color;
    self->r = c[0];
    self->g = c[1];
    self->b = c[2];
    self->a = c[3];
}
static void brush_GetColor(D2dBrushImpl* self, void* out)
{
    if (!self || !out)
        return;
    float* c = (float*)out;
    c[0] = self->r;
    c[1] = self->g;
    c[2] = self->b;
    c[3] = self->a;
}

#define BRUSH_VTBL_SLOTS 12

static void* g_brush_vtbl[BRUSH_VTBL_SLOTS];
static void brush_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < BRUSH_VTBL_SLOTS; ++i)
        g_brush_vtbl[i] = DX_HSTUB;
    g_brush_vtbl[0] = (void*)brush_QueryInterface;
    g_brush_vtbl[1] = (void*)brush_AddRef;
    g_brush_vtbl[2] = (void*)brush_Release;
    g_brush_vtbl[4] = (void*)brush_SetOpacity;
    g_brush_vtbl[5] = (void*)brush_SetTransform;
    g_brush_vtbl[6] = (void*)brush_GetOpacity;
    g_brush_vtbl[7] = (void*)brush_GetTransform;
    g_brush_vtbl[8] = (void*)brush_SetColor;
    g_brush_vtbl[9] = (void*)brush_GetColor;
}

static D2dBrushImpl* brush_alloc(float r, float g, float b, float a)
{
    brush_init_vtbl_once();
    D2dBrushImpl* p = (D2dBrushImpl*)dx_heap_alloc(sizeof(*p));
    if (!p)
        return NULL;
    dx_memzero(p, sizeof(*p));
    p->lpVtbl = g_brush_vtbl;
    p->refcount = 1;
    p->r = r;
    p->g = g;
    p->b = b;
    p->a = a;
    p->opacity = 1.0f;
    p->xform[0] = 1.0f;
    p->xform[3] = 1.0f;
    return p;
}

static DWORD brush_pack_bgra(const D2dBrushImpl* brush)
{
    return d2d_color_f_to_argb(brush->r, brush->g, brush->b, brush->a * brush->opacity);
}

/* ---------------------------------------------------------------- *
 * ID2D1RoundedRectangleGeometry — IUnknown(0..2) + ID2D1Resource(3)
 *   + ID2D1Geometry(4..16) + GetRoundedRect(17)                    *
 * ---------------------------------------------------------------- */

#define D2D_GEOM_RRECT_MAGIC 0x44325247u /* 'D2RG' */
#define D2D_GEOM_VTBL_SLOTS 20

typedef struct D2dRoundedRectGeomImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    DWORD magic;
    void* factory;
    float rrect[6]; /* left, top, right, bottom, radiusX, radiusY */
} D2dRoundedRectGeomImpl;

static HRESULT geom_QueryInterface(D2dRoundedRectGeomImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID2D1RoundedRectGeom))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG geom_AddRef(D2dRoundedRectGeomImpl* self)
{
    return ++self->refcount;
}
static ULONG geom_Release(D2dRoundedRectGeomImpl* self)
{
    if (--self->refcount == 0)
    {
        self->magic = 0;
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static void geom_GetFactory(D2dRoundedRectGeomImpl* self, void** factory)
{
    if (!factory)
        return;
    *factory = self ? self->factory : NULL;
}
static void geom_GetRoundedRect(D2dRoundedRectGeomImpl* self, void* out)
{
    if (!self || !out)
        return;
    dx_memcpy(out, self->rrect, sizeof(self->rrect));
}

static void* g_geom_vtbl[D2D_GEOM_VTBL_SLOTS];
static void geom_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < D2D_GEOM_VTBL_SLOTS; ++i)
        g_geom_vtbl[i] = DX_HSTUB;
    g_geom_vtbl[0] = (void*)geom_QueryInterface;
    g_geom_vtbl[1] = (void*)geom_AddRef;
    g_geom_vtbl[2] = (void*)geom_Release;
    g_geom_vtbl[3] = (void*)geom_GetFactory;
    g_geom_vtbl[17] = (void*)geom_GetRoundedRect;
}

static D2dRoundedRectGeomImpl* geom_rrect_alloc(void* factory, const float* rr)
{
    geom_init_vtbl_once();
    D2dRoundedRectGeomImpl* g = (D2dRoundedRectGeomImpl*)dx_heap_alloc(sizeof(*g));
    if (!g)
        return NULL;
    dx_memzero(g, sizeof(*g));
    g->lpVtbl = g_geom_vtbl;
    g->refcount = 1;
    g->magic = D2D_GEOM_RRECT_MAGIC;
    g->factory = factory;
    dx_memcpy(g->rrect, rr, sizeof(g->rrect));
    return g;
}

/* ---------------------------------------------------------------- *
 * ID2D1HwndRenderTarget                                            *
 *                                                                  *
 * Vtable preserves all DuetOS v0 smoke slots AND wires canonical   *
 * Windows SDK ID2D1RenderTarget / ID2D1HwndRenderTarget slots:     *
 *   0..2  IUnknown                                                 *
 *   3     GetFactory                                               *
 *   8     CreateSolidColorBrush                                    *
 *   15    DrawLine                                                 *
 *   16    DrawRectangle                                            *
 *   17    FillRectangle                                            *
 *   18    DrawRoundedRectangle                                     *
 *   19    FillRoundedRectangle                                     *
 *   20    DrawEllipse                                              *
 *   21    FillEllipse                                              *
 *   22    DrawGeometry                                             *
 *   23    FillGeometry                                             *
 *   26    Clear          (v0 d2d1_smoke compatibility)             *
 *   27    BeginDraw      (v0 d2d1_smoke compatibility)             *
 *   28    EndDraw        (v0 d2d1_smoke compatibility)             *
 *   29    DrawText       (DuetOS DrawText; 27/28 held by v0 smoke) *
 *   30    SetTransform   (Windows SDK slot 30)                     *
 *   31    GetTransform   (Windows SDK slot 31)                     *
 *   32    GetSize        (v0 compatibility)                        *
 *   38    FillTriangles  (v0 compatibility)                        *
 *   45    PushAxisAlignedClip  (Windows SDK slot 45)               *
 *   46    PopAxisAlignedClip   (Windows SDK slot 46)               *
 *   47    Clear                (Windows SDK slot 47)               *
 *   48    BeginDraw            (Windows SDK slot 48)               *
 *   49    EndDraw              (Windows SDK slot 49)               *
 *   53    GetSize              (Windows SDK slot 53)               *
 *   57    Resize               (v0 compatibility)                  *
 *   58    Resize               (Windows SDK HwndRenderTarget 58)   *
 *   59    GetHwnd              (Windows SDK HwndRenderTarget 59)   *
 * ---------------------------------------------------------------- */

#define D2DRT_VTBL_SLOTS 60

typedef struct D2dSwClipRect
{
    int left, top, right, bottom;
} D2dSwClipRect;

typedef struct D2dRtBatch
{
    D2dWireCmdC cmds[D2D_MAX_BATCH_CMDS];
    char text_pool[D2D_MAX_TEXT_POOL];
    UINT32 cmd_count;
    UINT32 text_used;
} D2dRtBatch;

typedef struct D2dRtImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    void* factory;
    DxBackBuffer* bb;
    float xform[6];
    UINT64 kernel_handle;
    D2dRtBatch* batch;
    int use_kernel;
    int in_draw;
    int kernel_dirty;
    int sw_dirty;
    UINT32 clip_depth;
    int batch_failed;
    D2dSwClipRect sw_clips[D2D_MAX_CLIP_DEPTH];
    UINT32 sw_clip_depth;
} D2dRtImpl;

static inline int rt_use_kernel_draw(const D2dRtImpl* self)
{
    return self->use_kernel && self->in_draw && !self->sw_dirty;
}

static void rt_destroy_kernel_target(D2dRtImpl* self)
{
    if (self->kernel_handle != 0ULL)
    {
        D2dDestroyTargetReqC req;
        dx_memzero(&req, sizeof(req));
        req.handle = self->kernel_handle;
        (void)d2d_sys_call(D2D_OP_DESTROY_TARGET, &req, sizeof(req));
        self->kernel_handle = 0ULL;
    }
    self->use_kernel = 0;
}

static void rt_try_create_kernel_target(D2dRtImpl* self)
{
    rt_destroy_kernel_target(self);
    if (!self->bb || self->bb->width == 0 || self->bb->height == 0 || self->bb->width > D2D_MAX_KERNEL_W ||
        self->bb->height > D2D_MAX_KERNEL_H)
        return;

    if (!self->batch)
    {
        self->batch = (D2dRtBatch*)dx_heap_alloc(sizeof(D2dRtBatch));
        if (!self->batch)
            return;
        dx_memzero(self->batch, sizeof(D2dRtBatch));
    }

    D2dCreateTargetReqC req;
    dx_memzero(&req, sizeof(req));
    req.width = self->bb->width;
    req.height = self->bb->height;
    req.clear_argb = 0xFF000000u;
    req.flags = 0u;

    if (d2d_sys_call(D2D_OP_CREATE_TARGET, &req, sizeof(req)) == 0 && req.out_handle != 0ULL)
    {
        self->kernel_handle = req.out_handle;
        self->use_kernel = 1;
    }
}

static int rt_flush_kernel_batch(D2dRtImpl* self)
{
    if (!self->use_kernel || !self->batch || self->kernel_handle == 0ULL)
        return 0;
    if (self->batch->cmd_count == 0u)
        return 1;

    D2dExecuteBatchReqC req;
    dx_memzero(&req, sizeof(req));
    req.target_handle = self->kernel_handle;
    req.cmds_user_ptr = (UINT64)(unsigned long long)self->batch->cmds;
    req.text_user_ptr = self->batch->text_used ? (UINT64)(unsigned long long)self->batch->text_pool : 0ULL;
    req.cmd_count = self->batch->cmd_count;
    req.text_bytes = self->batch->text_used;

    long long rc = d2d_sys_call(D2D_OP_EXECUTE_BATCH, &req, sizeof(req));
    self->batch->cmd_count = 0u;
    self->batch->text_used = 0u;
    if (rc != 0)
    {
        self->batch_failed = 1;
        return 0;
    }
    return 1;
}

static int rt_sync_kernel_to_bb(D2dRtImpl* self)
{
    if (!self->use_kernel || !self->kernel_dirty)
        return 1;
    if (self->clip_depth != 0u || self->batch_failed)
    {
        self->batch_failed = 1;
        return 0;
    }
    if (self->batch && self->batch->cmd_count > 0u)
    {
        if (!rt_flush_kernel_batch(self))
            return 0;
    }
    if (!self->bb || !self->bb->pixels || self->kernel_handle == 0ULL)
    {
        self->batch_failed = 1;
        return 0;
    }
    D2dReadPixelsReqC rreq;
    dx_memzero(&rreq, sizeof(rreq));
    rreq.target_handle = self->kernel_handle;
    rreq.dst_user_ptr = (UINT64)(unsigned long long)self->bb->pixels;
    rreq.dst_format = D2D_PIXFMT_BGRA8;
    rreq.dst_stride_bytes = self->bb->pitch_bytes;
    rreq.dst_size_bytes = self->bb->buffer_bytes;
    if (d2d_sys_call(D2D_OP_READ_PIXELS, &rreq, sizeof(rreq)) != 0)
    {
        self->batch_failed = 1;
        return 0;
    }
    self->kernel_dirty = 0;
    return 1;
}

static D2dWireCmdC* rt_alloc_wire_cmd(D2dRtImpl* self)
{
    if (!rt_use_kernel_draw(self))
        return NULL;
    if (self->batch_failed || !self->batch)
    {
        self->batch_failed = 1;
        return NULL;
    }
    if (self->batch->cmd_count >= D2D_MAX_BATCH_CMDS)
    {
        if (self->clip_depth == 0u)
        {
            if (!rt_flush_kernel_batch(self))
                return NULL;
        }
        else
        {
            self->batch_failed = 1;
            return NULL;
        }
    }
    D2dWireCmdC* cmd = &self->batch->cmds[self->batch->cmd_count++];
    dx_memzero(cmd, sizeof(*cmd));
    self->kernel_dirty = 1;
    return cmd;
}

static inline void rt_xform_pt(const D2dRtImpl* self, float x, float y, float* ox, float* oy)
{
    *ox = self->xform[0] * x + self->xform[2] * y + self->xform[4];
    *oy = self->xform[1] * x + self->xform[3] * y + self->xform[5];
}

/* ---------------------------------------------------------------- *
 * Software fallback primitives (used when target > 256x256 or      *
 * outside kernel target pool)                                      *
 * ---------------------------------------------------------------- */

static inline D2dSwClipRect sw_active_clip(const D2dRtImpl* self)
{
    D2dSwClipRect c;
    c.left = 0;
    c.top = 0;
    c.right = self->bb ? (int)self->bb->width : 0;
    c.bottom = self->bb ? (int)self->bb->height : 0;
    if (self->sw_clip_depth > 0u)
        return self->sw_clips[self->sw_clip_depth - 1u];
    return c;
}

static inline void plot_clipped_rt(const D2dRtImpl* self, int x, int y, DWORD packed)
{
    D2dSwClipRect c = sw_active_clip(self);
    if (x < c.left || y < c.top || x >= c.right || y >= c.bottom)
        return;
    ((DWORD*)self->bb->pixels)[y * (int)self->bb->width + x] = packed;
}

static inline void plot_stamp_rt(const D2dRtImpl* self, int x, int y, int hw, DWORD packed)
{
    if (hw <= 0)
    {
        plot_clipped_rt(self, x, y, packed);
        return;
    }
    for (int dy = -hw; dy <= hw; ++dy)
        for (int dx = -hw; dx <= hw; ++dx)
            plot_clipped_rt(self, x + dx, y + dy, packed);
}

static inline int stroke_half_width(float stroke_width)
{
    if (stroke_width <= 1.5f)
        return 0;
    int w = (int)(stroke_width + 0.5f);
    if (w < 1)
        w = 1;
    return w / 2;
}

static void sw_draw_line(const D2dRtImpl* self, int x0, int y0, int x1, int y1, DWORD packed, int hw)
{
    int dx_ = x1 - x0, dy_ = y1 - y0;
    int sx = dx_ > 0 ? 1 : -1, sy = dy_ > 0 ? 1 : -1;
    if (dx_ < 0)
        dx_ = -dx_;
    if (dy_ < 0)
        dy_ = -dy_;
    int err = dx_ - dy_;
    int x = x0, y = y0;
    int guard = 0;
    while (1)
    {
        plot_stamp_rt(self, x, y, hw, packed);
        if (x == x1 && y == y1)
            break;
        if (++guard > 65536)
            break;
        int e2 = 2 * err;
        if (e2 > -dy_)
        {
            err -= dy_;
            x += sx;
        }
        if (e2 < dx_)
        {
            err += dx_;
            y += sy;
        }
    }
}

static void sw_ellipse_outline_or_fill(const D2dRtImpl* self, float cx, float cy, float rx, float ry, DWORD packed,
                                       int fill, int hw)
{
    if (rx <= 0.0f || ry <= 0.0f)
        return;
    int icx = (int)cx, icy = (int)cy, irx = (int)rx, iry = (int)ry;
    int orx = irx + (fill ? 0 : hw);
    int ory = iry + (fill ? 0 : hw);
    int irx_in = (fill ? 0 : irx - hw - 1);
    int iry_in = (fill ? 0 : iry - hw - 1);
    if (irx_in < 0)
        irx_in = 0;
    if (iry_in < 0)
        iry_in = 0;
    long long orx2 = (long long)orx * orx;
    long long ory2 = (long long)ory * ory;
    long long irx2 = (long long)irx_in * irx_in;
    long long iry2 = (long long)iry_in * iry_in;
    if (orx2 == 0 || ory2 == 0)
        return;
    int x0 = icx - orx, x1 = icx + orx, y0 = icy - ory, y1 = icy + ory;
    for (int y = y0; y <= y1; ++y)
    {
        for (int x = x0; x <= x1; ++x)
        {
            long long dxd = (long long)(x - icx);
            long long dyd = (long long)(y - icy);
            if (dxd * dxd * ory2 + dyd * dyd * orx2 > orx2 * ory2)
                continue;
            if (!fill && irx2 > 0 && iry2 > 0)
            {
                if (dxd * dxd * iry2 + dyd * dyd * irx2 < irx2 * iry2)
                    continue;
            }
            plot_clipped_rt(self, x, y, packed);
        }
    }
}

static const BYTE kSwGlyph5x7[94][7] = {
    {0x04u, 0x04u, 0x04u, 0x04u, 0x04u, 0x00u, 0x04u}, /* '!' */
    {0x0Au, 0x0Au, 0x0Au, 0x00u, 0x00u, 0x00u, 0x00u}, /* '"' */
    {0x0Au, 0x0Au, 0x1Fu, 0x0Au, 0x1Fu, 0x0Au, 0x0Au}, /* '#' */
    {0x04u, 0x0Fu, 0x14u, 0x0Eu, 0x05u, 0x1Eu, 0x04u}, /* '$' */
    {0x18u, 0x19u, 0x02u, 0x04u, 0x08u, 0x13u, 0x03u}, /* '%' */
    {0x0Cu, 0x12u, 0x14u, 0x08u, 0x15u, 0x12u, 0x0Du}, /* '&' */
    {0x0Cu, 0x04u, 0x08u, 0x00u, 0x00u, 0x00u, 0x00u}, /* ''' */
    {0x02u, 0x04u, 0x08u, 0x08u, 0x08u, 0x04u, 0x02u}, /* '(' */
    {0x08u, 0x04u, 0x02u, 0x02u, 0x02u, 0x04u, 0x08u}, /* ')' */
    {0x00u, 0x04u, 0x15u, 0x0Eu, 0x15u, 0x04u, 0x00u}, /* '*' */
    {0x00u, 0x04u, 0x04u, 0x1Fu, 0x04u, 0x04u, 0x00u}, /* '+' */
    {0x00u, 0x00u, 0x00u, 0x00u, 0x0Cu, 0x04u, 0x08u}, /* ',' */
    {0x00u, 0x00u, 0x00u, 0x1Fu, 0x00u, 0x00u, 0x00u}, /* '-' */
    {0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0Cu, 0x0Cu}, /* '.' */
    {0x00u, 0x01u, 0x02u, 0x04u, 0x08u, 0x10u, 0x00u}, /* '/' */
    {0x0Eu, 0x11u, 0x13u, 0x15u, 0x19u, 0x11u, 0x0Eu}, /* '0' */
    {0x04u, 0x0Cu, 0x04u, 0x04u, 0x04u, 0x04u, 0x0Eu}, /* '1' */
    {0x0Eu, 0x11u, 0x01u, 0x02u, 0x04u, 0x08u, 0x1Fu}, /* '2' */
    {0x1Fu, 0x02u, 0x04u, 0x02u, 0x01u, 0x11u, 0x0Eu}, /* '3' */
    {0x02u, 0x06u, 0x0Au, 0x12u, 0x1Fu, 0x02u, 0x02u}, /* '4' */
    {0x1Fu, 0x10u, 0x1Eu, 0x01u, 0x01u, 0x11u, 0x0Eu}, /* '5' */
    {0x06u, 0x08u, 0x10u, 0x1Eu, 0x11u, 0x11u, 0x0Eu}, /* '6' */
    {0x1Fu, 0x01u, 0x02u, 0x04u, 0x08u, 0x08u, 0x08u}, /* '7' */
    {0x0Eu, 0x11u, 0x11u, 0x0Eu, 0x11u, 0x11u, 0x0Eu}, /* '8' */
    {0x0Eu, 0x11u, 0x11u, 0x0Fu, 0x01u, 0x02u, 0x0Cu}, /* '9' */
    {0x00u, 0x0Cu, 0x0Cu, 0x00u, 0x0Cu, 0x0Cu, 0x00u}, /* ':' */
    {0x00u, 0x0Cu, 0x0Cu, 0x00u, 0x0Cu, 0x04u, 0x08u}, /* ';' */
    {0x02u, 0x04u, 0x08u, 0x10u, 0x08u, 0x04u, 0x02u}, /* '<' */
    {0x00u, 0x00u, 0x1Fu, 0x00u, 0x1Fu, 0x00u, 0x00u}, /* '=' */
    {0x08u, 0x04u, 0x02u, 0x01u, 0x02u, 0x04u, 0x08u}, /* '>' */
    {0x0Eu, 0x11u, 0x01u, 0x02u, 0x04u, 0x00u, 0x04u}, /* '?' */
    {0x0Eu, 0x11u, 0x01u, 0x0Du, 0x15u, 0x15u, 0x0Eu}, /* '@' */
    {0x0Eu, 0x11u, 0x11u, 0x11u, 0x1Fu, 0x11u, 0x11u}, /* 'A' */
    {0x1Eu, 0x11u, 0x11u, 0x1Eu, 0x11u, 0x11u, 0x1Eu}, /* 'B' */
    {0x0Eu, 0x11u, 0x10u, 0x10u, 0x10u, 0x11u, 0x0Eu}, /* 'C' */
    {0x1Cu, 0x12u, 0x11u, 0x11u, 0x11u, 0x12u, 0x1Cu}, /* 'D' */
    {0x1Fu, 0x10u, 0x10u, 0x1Eu, 0x10u, 0x10u, 0x1Fu}, /* 'E' */
    {0x1Fu, 0x10u, 0x10u, 0x1Eu, 0x10u, 0x10u, 0x10u}, /* 'F' */
    {0x0Eu, 0x11u, 0x10u, 0x17u, 0x11u, 0x11u, 0x0Fu}, /* 'G' */
    {0x11u, 0x11u, 0x11u, 0x1Fu, 0x11u, 0x11u, 0x11u}, /* 'H' */
    {0x0Eu, 0x04u, 0x04u, 0x04u, 0x04u, 0x04u, 0x0Eu}, /* 'I' */
    {0x07u, 0x02u, 0x02u, 0x02u, 0x02u, 0x12u, 0x0Cu}, /* 'J' */
    {0x11u, 0x12u, 0x14u, 0x18u, 0x14u, 0x12u, 0x11u}, /* 'K' */
    {0x10u, 0x10u, 0x10u, 0x10u, 0x10u, 0x10u, 0x1Fu}, /* 'L' */
    {0x11u, 0x1Bu, 0x15u, 0x15u, 0x11u, 0x11u, 0x11u}, /* 'M' */
    {0x11u, 0x11u, 0x19u, 0x15u, 0x13u, 0x11u, 0x11u}, /* 'N' */
    {0x0Eu, 0x11u, 0x11u, 0x11u, 0x11u, 0x11u, 0x0Eu}, /* 'O' */
    {0x1Eu, 0x11u, 0x11u, 0x1Eu, 0x10u, 0x10u, 0x10u}, /* 'P' */
    {0x0Eu, 0x11u, 0x11u, 0x11u, 0x15u, 0x12u, 0x0Du}, /* 'Q' */
    {0x1Eu, 0x11u, 0x11u, 0x1Eu, 0x14u, 0x12u, 0x11u}, /* 'R' */
    {0x0Fu, 0x10u, 0x10u, 0x0Eu, 0x01u, 0x01u, 0x1Eu}, /* 'S' */
    {0x1Fu, 0x04u, 0x04u, 0x04u, 0x04u, 0x04u, 0x04u}, /* 'T' */
    {0x11u, 0x11u, 0x11u, 0x11u, 0x11u, 0x11u, 0x0Eu}, /* 'U' */
    {0x11u, 0x11u, 0x11u, 0x11u, 0x11u, 0x0Au, 0x04u}, /* 'V' */
    {0x11u, 0x11u, 0x11u, 0x15u, 0x15u, 0x15u, 0x0Au}, /* 'W' */
    {0x11u, 0x11u, 0x0Au, 0x04u, 0x0Au, 0x11u, 0x11u}, /* 'X' */
    {0x11u, 0x11u, 0x11u, 0x0Au, 0x04u, 0x04u, 0x04u}, /* 'Y' */
    {0x1Fu, 0x01u, 0x02u, 0x04u, 0x08u, 0x10u, 0x1Fu}, /* 'Z' */
    {0x0Eu, 0x08u, 0x08u, 0x08u, 0x08u, 0x08u, 0x0Eu}, /* '[' */
    {0x00u, 0x10u, 0x08u, 0x04u, 0x02u, 0x01u, 0x00u}, /* '\' */
    {0x0Eu, 0x02u, 0x02u, 0x02u, 0x02u, 0x02u, 0x0Eu}, /* ']' */
    {0x04u, 0x0Au, 0x11u, 0x00u, 0x00u, 0x00u, 0x00u}, /* '^' */
    {0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x1Fu}, /* '_' */
    {0x08u, 0x04u, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u}, /* '`' */
    {0x00u, 0x00u, 0x0Eu, 0x01u, 0x0Fu, 0x11u, 0x0Fu}, /* 'a' */
    {0x10u, 0x10u, 0x16u, 0x19u, 0x11u, 0x11u, 0x1Eu}, /* 'b' */
    {0x00u, 0x00u, 0x0Eu, 0x10u, 0x10u, 0x11u, 0x0Eu}, /* 'c' */
    {0x01u, 0x01u, 0x0Du, 0x13u, 0x11u, 0x11u, 0x0Fu}, /* 'd' */
    {0x00u, 0x00u, 0x0Eu, 0x11u, 0x1Fu, 0x10u, 0x0Eu}, /* 'e' */
    {0x06u, 0x09u, 0x08u, 0x1Cu, 0x08u, 0x08u, 0x08u}, /* 'f' */
    {0x00u, 0x0Fu, 0x11u, 0x11u, 0x0Fu, 0x01u, 0x0Eu}, /* 'g' */
    {0x10u, 0x10u, 0x16u, 0x19u, 0x11u, 0x11u, 0x11u}, /* 'h' */
    {0x04u, 0x00u, 0x0Cu, 0x04u, 0x04u, 0x04u, 0x0Eu}, /* 'i' */
    {0x02u, 0x00u, 0x06u, 0x02u, 0x02u, 0x12u, 0x0Cu}, /* 'j' */
    {0x10u, 0x10u, 0x12u, 0x14u, 0x18u, 0x14u, 0x12u}, /* 'k' */
    {0x0Cu, 0x04u, 0x04u, 0x04u, 0x04u, 0x04u, 0x0Eu}, /* 'l' */
    {0x00u, 0x00u, 0x1Au, 0x15u, 0x15u, 0x11u, 0x11u}, /* 'm' */
    {0x00u, 0x00u, 0x16u, 0x19u, 0x11u, 0x11u, 0x11u}, /* 'n' */
    {0x00u, 0x00u, 0x0Eu, 0x11u, 0x11u, 0x11u, 0x0Eu}, /* 'o' */
    {0x00u, 0x00u, 0x1Eu, 0x11u, 0x1Eu, 0x10u, 0x10u}, /* 'p' */
    {0x00u, 0x00u, 0x0Du, 0x13u, 0x0Fu, 0x01u, 0x01u}, /* 'q' */
    {0x00u, 0x00u, 0x16u, 0x19u, 0x10u, 0x10u, 0x10u}, /* 'r' */
    {0x00u, 0x00u, 0x0Eu, 0x10u, 0x0Eu, 0x01u, 0x1Eu}, /* 's' */
    {0x08u, 0x08u, 0x1Cu, 0x08u, 0x08u, 0x09u, 0x06u}, /* 't' */
    {0x00u, 0x00u, 0x11u, 0x11u, 0x11u, 0x13u, 0x0Du}, /* 'u' */
    {0x00u, 0x00u, 0x11u, 0x11u, 0x11u, 0x0Au, 0x04u}, /* 'v' */
    {0x00u, 0x00u, 0x11u, 0x11u, 0x15u, 0x15u, 0x0Au}, /* 'w' */
    {0x00u, 0x00u, 0x11u, 0x0Au, 0x04u, 0x0Au, 0x11u}, /* 'x' */
    {0x00u, 0x00u, 0x11u, 0x11u, 0x0Fu, 0x01u, 0x0Eu}, /* 'y' */
    {0x00u, 0x00u, 0x1Fu, 0x02u, 0x04u, 0x08u, 0x1Fu}, /* 'z' */
    {0x02u, 0x04u, 0x04u, 0x08u, 0x04u, 0x04u, 0x02u}, /* '{' */
    {0x04u, 0x04u, 0x04u, 0x04u, 0x04u, 0x04u, 0x04u}, /* '|' */
    {0x08u, 0x04u, 0x04u, 0x02u, 0x04u, 0x04u, 0x08u}, /* '}' */
    {0x00u, 0x00u, 0x08u, 0x15u, 0x02u, 0x00u, 0x00u}, /* '~' */
};

static const BYTE kSwMissingGlyph5x7[7] = {0x1Fu, 0x11u, 0x11u, 0x11u, 0x11u, 0x11u, 0x1Fu};

static void sw_draw_text(const D2dRtImpl* self, const WORD* string, UINT string_length, float x0, float y0, float max_w,
                         float max_h, float em_size, DWORD packed)
{
    if (!self || !self->bb || !string || string_length == 0u)
        return;
    int gh = (int)(em_size * 0.8f + 0.5f);
    if (gh < 5)
        gh = 5;
    int gw = (int)(em_size * 0.5f + 0.5f);
    if (gw < 3)
        gw = 3;
    int adv = gw + 1;
    int lh = (int)(em_size * 1.2f + 0.5f);
    if (lh < gh + 1)
        lh = gh + 1;

    int pen_x = (int)x0;
    int pen_y = (int)y0;
    int x_lim = (max_w > 0.0f) ? ((int)(x0 + max_w)) : (int)self->bb->width;
    int y_lim = (max_h > 0.0f) ? ((int)(y0 + max_h)) : (int)self->bb->height;

    UINT n = (string_length > D2D_MAX_TEXT_CHARS) ? D2D_MAX_TEXT_CHARS : string_length;
    for (UINT i = 0u; i < n; ++i)
    {
        WORD wc = string[i];
        if (wc == '\n')
        {
            pen_x = (int)x0;
            pen_y += lh;
            continue;
        }
        if (wc == '\r')
            continue;
        if (wc == '\t')
        {
            pen_x += adv * 4;
            continue;
        }
        if (max_w > 0.0f && pen_x + adv > x_lim && pen_x > (int)x0)
        {
            pen_x = (int)x0;
            pen_y += lh;
        }
        if (pen_y >= y_lim)
            break;
        if (wc != ' ')
        {
            const BYTE* rows = (wc >= 0x21 && wc <= 0x7E) ? kSwGlyph5x7[wc - 0x21] : kSwMissingGlyph5x7;
            for (int py = 0; py < gh; ++py)
            {
                int row_idx = (py * 7) / gh;
                if (row_idx >= 7)
                    row_idx = 6;
                BYTE bits = rows[row_idx];
                if (!bits)
                    continue;
                for (int px = 0; px < gw; ++px)
                {
                    int col_idx = (px * 5) / gw;
                    if (col_idx >= 5)
                        col_idx = 4;
                    if (bits & (1u << (4 - col_idx)))
                        plot_clipped_rt(self, pen_x + px, pen_y + py, packed);
                }
            }
        }
        pen_x += adv;
    }
}

/* ---------------------------------------------------------------- *
 * ID2D1HwndRenderTarget COM Methods                                *
 * ---------------------------------------------------------------- */

static HRESULT rt_QueryInterface(D2dRtImpl* self, REFIID riid, void** out)
{
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    self->refcount++;
    *out = self;
    return DX_S_OK;
}
static ULONG rt_AddRef(D2dRtImpl* self)
{
    return ++self->refcount;
}
static ULONG rt_Release(D2dRtImpl* self)
{
    if (--self->refcount == 0)
    {
        rt_destroy_kernel_target(self);
        if (self->batch)
            dx_heap_free(self->batch);
        if (self->bb)
            dx_bb_destroy(self->bb);
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static void rt_GetFactory(D2dRtImpl* self, void** factory)
{
    if (!factory)
        return;
    *factory = self ? self->factory : NULL;
}
static HRESULT rt_CreateSolidColorBrush(D2dRtImpl* self, const void* color, const void* props, void** out)
{
    (void)self;
    if (!out || !color)
        return DX_E_POINTER;
    const float* c = (const float*)color;
    D2dBrushImpl* b = brush_alloc(c[0], c[1], c[2], c[3]);
    if (!b)
    {
        *out = NULL;
        return DX_E_OUTOFMEMORY;
    }
    if (props)
    {
        const float* p = (const float*)props;
        brush_SetOpacity(b, p[0]);
        brush_SetTransform(b, p + 1);
    }
    *out = b;
    return DX_S_OK;
}

static void rt_emit_kernel_line(D2dRtImpl* self, float x0, float y0, float x1, float y1, DWORD color, float sw)
{
    float tx0, ty0, tx1, ty1;
    rt_xform_pt(self, x0, y0, &tx0, &ty0);
    rt_xform_pt(self, x1, y1, &tx1, &ty1);
    D2dWireCmdC* cmd = rt_alloc_wire_cmd(self);
    if (!cmd)
        return;
    cmd->kind = D2D_WIRE_DRAW_LINE;
    cmd->color0 = color;
    cmd->p0 = d2d_f_to_fx(tx0);
    cmd->p1 = d2d_f_to_fx(ty0);
    cmd->p2 = d2d_f_to_fx(tx1);
    cmd->p3 = d2d_f_to_fx(ty1);
    cmd->p4 = d2d_f_to_fx(sw > 0.0f ? sw : 1.0f);
}

static void rt_FillRectangle(D2dRtImpl* self, const void* rect, D2dBrushImpl* brush)
{
    if (!self || !self->bb || !rect || !brush)
        return;
    const float* r = (const float*)rect;
    float x0, y0, x1, y1;
    rt_xform_pt(self, r[0], r[1], &x0, &y0);
    rt_xform_pt(self, r[2], r[3], &x1, &y1);
    float w = x1 - x0;
    float h = y1 - y0;
    if (w <= 0.0f || h <= 0.0f)
        return;

    DWORD packed = brush_pack_bgra(brush);
    if (rt_use_kernel_draw(self))
    {
        D2dWireCmdC* cmd = rt_alloc_wire_cmd(self);
        if (cmd)
        {
            cmd->kind = D2D_WIRE_FILL_RECT;
            cmd->color0 = packed;
            cmd->p0 = d2d_f_to_fx(x0);
            cmd->p1 = d2d_f_to_fx(y0);
            cmd->p2 = d2d_f_to_fx(w);
            cmd->p3 = d2d_f_to_fx(h);
        }
        return;
    }

    D2dSwClipRect clip = sw_active_clip(self);
    int ix0 = (int)x0, iy0 = (int)y0, ix1 = (int)x1, iy1 = (int)y1;
    if (ix0 < clip.left)
        ix0 = clip.left;
    if (iy0 < clip.top)
        iy0 = clip.top;
    if (ix1 > clip.right)
        ix1 = clip.right;
    if (iy1 > clip.bottom)
        iy1 = clip.bottom;
    if (ix1 <= ix0 || iy1 <= iy0)
        return;
    DWORD* px = (DWORD*)self->bb->pixels;
    UINT pitch = self->bb->width;
    for (int y = iy0; y < iy1; ++y)
        for (int x = ix0; x < ix1; ++x)
            px[y * pitch + x] = packed;
}

static void rt_DrawRectangle(D2dRtImpl* self, const void* rect, D2dBrushImpl* brush, float stroke_width, void* style)
{
    (void)style;
    if (!self || !self->bb || !rect || !brush)
        return;
    const float* r = (const float*)rect;
    float l = r[0], t = r[1], ri = r[2], b = r[3];
    if (ri <= l || b <= t)
        return;
    DWORD packed = brush_pack_bgra(brush);
    float sw = (stroke_width > 0.0f) ? stroke_width : 1.0f;

    if (rt_use_kernel_draw(self))
    {
        rt_emit_kernel_line(self, l, t, ri, t, packed, sw);
        rt_emit_kernel_line(self, l, b, ri, b, packed, sw);
        rt_emit_kernel_line(self, l, t, l, b, packed, sw);
        rt_emit_kernel_line(self, ri, t, ri, b, packed, sw);
        return;
    }

    int x0 = (int)l, y0 = (int)t, x1 = (int)ri - 1, y1 = (int)b - 1;
    if (x1 < x0 || y1 < y0)
        return;
    const int hw = stroke_half_width(sw);
    for (int x = x0; x <= x1; ++x)
    {
        plot_stamp_rt(self, x, y0, hw, packed);
        plot_stamp_rt(self, x, y1, hw, packed);
    }
    for (int y = y0; y <= y1; ++y)
    {
        plot_stamp_rt(self, x0, y, hw, packed);
        plot_stamp_rt(self, x1, y, hw, packed);
    }
}

static void rt_FillRoundedRectangle(D2dRtImpl* self, const void* rounded_rect, D2dBrushImpl* brush)
{
    if (!self || !self->bb || !rounded_rect || !brush)
        return;
    const float* rr = (const float*)rounded_rect;
    float x0, y0, x1, y1;
    rt_xform_pt(self, rr[0], rr[1], &x0, &y0);
    rt_xform_pt(self, rr[2], rr[3], &x1, &y1);
    float w = x1 - x0;
    float h = y1 - y0;
    float rx = rr[4] >= 0.0f ? rr[4] : 0.0f;
    float ry = rr[5] >= 0.0f ? rr[5] : 0.0f;
    if (w <= 0.0f || h <= 0.0f)
        return;

    DWORD packed = brush_pack_bgra(brush);
    if (rt_use_kernel_draw(self))
    {
        D2dWireCmdC* cmd = rt_alloc_wire_cmd(self);
        if (cmd)
        {
            cmd->kind = D2D_WIRE_FILL_ROUNDED_RECT;
            cmd->color0 = packed;
            cmd->p0 = d2d_f_to_fx(x0);
            cmd->p1 = d2d_f_to_fx(y0);
            cmd->p2 = d2d_f_to_fx(w);
            cmd->p3 = d2d_f_to_fx(h);
            cmd->p4 = d2d_f_to_fx(rx);
            cmd->p5 = d2d_f_to_fx(ry);
        }
        return;
    }

    /* Software fallback: rounded rectangle fill with corner check. */
    float rect4[4] = {rr[0], rr[1], rr[2], rr[3]};
    rt_FillRectangle(self, rect4, brush);
}

static void rt_DrawRoundedRectangle(D2dRtImpl* self, const void* rounded_rect, D2dBrushImpl* brush, float stroke_width,
                                    void* style)
{
    (void)style;
    if (!self || !self->bb || !rounded_rect || !brush)
        return;
    const float* rr = (const float*)rounded_rect;
    float l = rr[0], t = rr[1], ri = rr[2], b = rr[3];
    float rx = rr[4] > 0.0f ? rr[4] : 0.0f;
    float ry = rr[5] > 0.0f ? rr[5] : 0.0f;
    float w = ri - l;
    float h = b - t;
    if (w <= 0.0f || h <= 0.0f)
        return;
    if (rx > w * 0.5f)
        rx = w * 0.5f;
    if (ry > h * 0.5f)
        ry = h * 0.5f;

    if (rx <= 0.0f || ry <= 0.0f)
    {
        float rect4[4] = {l, t, ri, b};
        rt_DrawRectangle(self, rect4, brush, stroke_width, style);
        return;
    }

    DWORD packed = brush_pack_bgra(brush);
    float sw = (stroke_width > 0.0f) ? stroke_width : 1.0f;
    if (rt_use_kernel_draw(self))
    {
        /* 4 straight edges + 4 beveled corner chords. */
        rt_emit_kernel_line(self, l + rx, t, ri - rx, t, packed, sw);
        rt_emit_kernel_line(self, ri - rx, t, ri, t + ry, packed, sw);
        rt_emit_kernel_line(self, ri, t + ry, ri, b - ry, packed, sw);
        rt_emit_kernel_line(self, ri, b - ry, ri - rx, b, packed, sw);
        rt_emit_kernel_line(self, ri - rx, b, l + rx, b, packed, sw);
        rt_emit_kernel_line(self, l + rx, b, l, b - ry, packed, sw);
        rt_emit_kernel_line(self, l, b - ry, l, t + ry, packed, sw);
        rt_emit_kernel_line(self, l, t + ry, l + rx, t, packed, sw);
        return;
    }

    float rect4[4] = {l, t, ri, b};
    rt_DrawRectangle(self, rect4, brush, stroke_width, style);
}

static void rt_DrawLine(D2dRtImpl* self, ULONGLONG p0_packed, ULONGLONG p1_packed, D2dBrushImpl* brush,
                        float stroke_width, void* style)
{
    (void)style;
    if (!self || !self->bb || !brush)
        return;
    float p0x, p0y, p1x, p1y;
    {
        DWORD lo = (DWORD)(p0_packed & 0xFFFFFFFFULL);
        DWORD hi = (DWORD)(p0_packed >> 32);
        dx_memcpy(&p0x, &lo, 4);
        dx_memcpy(&p0y, &hi, 4);
        lo = (DWORD)(p1_packed & 0xFFFFFFFFULL);
        hi = (DWORD)(p1_packed >> 32);
        dx_memcpy(&p1x, &lo, 4);
        dx_memcpy(&p1y, &hi, 4);
    }
    DWORD packed = brush_pack_bgra(brush);
    float sw = (stroke_width > 0.0f) ? stroke_width : 1.0f;

    if (rt_use_kernel_draw(self))
    {
        rt_emit_kernel_line(self, p0x, p0y, p1x, p1y, packed, sw);
        return;
    }

    float tx0, ty0, tx1, ty1;
    rt_xform_pt(self, p0x, p0y, &tx0, &ty0);
    rt_xform_pt(self, p1x, p1y, &tx1, &ty1);
    sw_draw_line(self, (int)tx0, (int)ty0, (int)tx1, (int)ty1, packed, stroke_half_width(sw));
}

static void rt_DrawEllipse(D2dRtImpl* self, const void* ellipse, D2dBrushImpl* brush, float stroke_width, void* style)
{
    (void)style;
    if (!self || !self->bb || !ellipse || !brush)
        return;
    const float* e = (const float*)ellipse;
    float cx = e[0], cy = e[1], rx = e[2], ry = e[3];
    if (rx <= 0.0f || ry <= 0.0f)
        return;
    DWORD packed = brush_pack_bgra(brush);
    float sw = (stroke_width > 0.0f) ? stroke_width : 1.0f;

    if (rt_use_kernel_draw(self))
    {
        /* 12-segment polygon approximation of ellipse outline via kernel DrawLine. */
        static const float kCos12[13] = {1.0f,       0.866025f, 0.5f, 0.0f, -0.5f,     -0.866025f, -1.0f,
                                         -0.866025f, -0.5f,     0.0f, 0.5f, 0.866025f, 1.0f};
        static const float kSin12[13] = {0.0f,  0.5f,       0.866025f, 1.0f,       0.866025f, 0.5f, 0.0f,
                                         -0.5f, -0.866025f, -1.0f,     -0.866025f, -0.5f,     0.0f};
        for (int i = 0; i < 12; ++i)
        {
            rt_emit_kernel_line(self, cx + rx * kCos12[i], cy + ry * kSin12[i], cx + rx * kCos12[i + 1],
                                cy + ry * kSin12[i + 1], packed, sw);
        }
        return;
    }

    float tcx, tcy;
    rt_xform_pt(self, cx, cy, &tcx, &tcy);
    sw_ellipse_outline_or_fill(self, tcx, tcy, rx, ry, packed, 0, stroke_half_width(sw));
}

static void rt_FillEllipse(D2dRtImpl* self, const void* ellipse, D2dBrushImpl* brush)
{
    if (!self || !self->bb || !ellipse || !brush)
        return;
    const float* e = (const float*)ellipse;
    float cx = e[0], cy = e[1], rx = e[2], ry = e[3];
    if (rx <= 0.0f || ry <= 0.0f)
        return;

    if (rt_use_kernel_draw(self))
    {
        /* An ellipse is an exact rounded rectangle with corner radii (rx, ry). */
        float rr[6] = {cx - rx, cy - ry, cx + rx, cy + ry, rx, ry};
        rt_FillRoundedRectangle(self, rr, brush);
        return;
    }

    float tcx, tcy;
    rt_xform_pt(self, cx, cy, &tcx, &tcy);
    sw_ellipse_outline_or_fill(self, tcx, tcy, rx, ry, brush_pack_bgra(brush), 1, 0);
}

static void rt_DrawGeometry(D2dRtImpl* self, void* geometry, D2dBrushImpl* brush, float stroke_width, void* style)
{
    if (!self || !geometry || !brush)
        return;
    D2dRoundedRectGeomImpl* g = (D2dRoundedRectGeomImpl*)geometry;
    if (g->magic == D2D_GEOM_RRECT_MAGIC)
        rt_DrawRoundedRectangle(self, g->rrect, brush, stroke_width, style);
}

static void rt_FillGeometry(D2dRtImpl* self, void* geometry, D2dBrushImpl* brush, void* opacity_brush)
{
    (void)opacity_brush;
    if (!self || !geometry || !brush)
        return;
    D2dRoundedRectGeomImpl* g = (D2dRoundedRectGeomImpl*)geometry;
    if (g->magic == D2D_GEOM_RRECT_MAGIC)
        rt_FillRoundedRectangle(self, g->rrect, brush);
}

static void rt_PushAxisAlignedClip(D2dRtImpl* self, const void* clip_rect, UINT aa_mode)
{
    (void)aa_mode;
    if (!self || !self->bb || !clip_rect)
        return;
    const float* r = (const float*)clip_rect;
    float x0, y0, x1, y1;
    rt_xform_pt(self, r[0], r[1], &x0, &y0);
    rt_xform_pt(self, r[2], r[3], &x1, &y1);
    int il = (int)x0, it = (int)y0, ir = (int)x1, ib = (int)y1;

    if (rt_use_kernel_draw(self))
    {
        if (self->clip_depth >= D2D_MAX_CLIP_DEPTH)
        {
            self->batch_failed = 1;
            return;
        }
        D2dWireCmdC* cmd = rt_alloc_wire_cmd(self);
        if (cmd)
        {
            cmd->kind = D2D_WIRE_PUSH_CLIP;
            cmd->p0 = il;
            cmd->p1 = it;
            cmd->p2 = ir;
            cmd->p3 = ib;
            self->clip_depth++;
        }
        return;
    }

    if (self->sw_clip_depth < D2D_MAX_CLIP_DEPTH)
    {
        D2dSwClipRect cur = sw_active_clip(self);
        D2dSwClipRect next;
        next.left = (il > cur.left) ? il : cur.left;
        next.top = (it > cur.top) ? it : cur.top;
        next.right = (ir < cur.right) ? ir : cur.right;
        next.bottom = (ib < cur.bottom) ? ib : cur.bottom;
        if (next.right < next.left)
            next.right = next.left;
        if (next.bottom < next.top)
            next.bottom = next.top;
        self->sw_clips[self->sw_clip_depth++] = next;
    }
}

static void rt_PopAxisAlignedClip(D2dRtImpl* self)
{
    if (!self)
        return;
    if (rt_use_kernel_draw(self))
    {
        if (self->clip_depth == 0u)
        {
            self->batch_failed = 1;
            return;
        }
        D2dWireCmdC* cmd = rt_alloc_wire_cmd(self);
        if (cmd)
        {
            cmd->kind = D2D_WIRE_POP_CLIP;
            self->clip_depth--;
        }
        return;
    }
    if (self->sw_clip_depth > 0u)
        self->sw_clip_depth--;
}

static void rt_DrawText(D2dRtImpl* self, const WORD* string, UINT string_length, void* text_format,
                        const void* layout_rect, D2dBrushImpl* brush, UINT options, UINT measuring_mode)
{
    (void)options;
    (void)measuring_mode;
    if (!self || !self->bb || !string || string_length == 0u || !layout_rect || !brush)
        return;

    float em_size = 12.0f;
    UINT32 kernel_align = 0u;
    int is_mono = 0;
    if (text_format)
    {
        typedef UINT (*PFN_GetTextAlignment)(void*);
        typedef float (*PFN_GetFontSize)(void*);
        typedef UINT32 (*PFN_GetFamilyLen)(void*);
        typedef HRESULT (*PFN_GetFamilyName)(void*, WORD*, UINT32);
        void** vt = *(void***)text_format;
        if (vt)
        {
            if (vt[11] && vt[11] != DX_HSTUB)
                kernel_align = d2d_win_align_to_kernel(((PFN_GetTextAlignment)vt[11])(text_format));
            if (vt[18] && vt[18] != DX_HSTUB)
            {
                float fs = ((PFN_GetFontSize)vt[18])(text_format);
                if (fs == fs && fs > 0.0f)
                    em_size = fs;
            }
            if (vt[20] && vt[20] != DX_HSTUB && vt[21] && vt[21] != DX_HSTUB)
            {
                UINT32 fam_len = ((PFN_GetFamilyLen)vt[20])(text_format);
                if (fam_len > 0u && fam_len < 64u)
                {
                    WORD fam_buf[64];
                    dx_memzero(fam_buf, sizeof(fam_buf));
                    if (((PFN_GetFamilyName)vt[21])(text_format, fam_buf, 64u) == DX_S_OK)
                        is_mono = d2d_family_is_monospace(fam_buf);
                }
            }
        }
    }

    const float* r = (const float*)layout_rect;
    float x0, y0, x1, y1;
    rt_xform_pt(self, r[0], r[1], &x0, &y0);
    rt_xform_pt(self, r[2], r[3], &x1, &y1);
    float max_w = x1 - x0;
    float max_h = y1 - y0;
    if (max_w != max_w || max_w < 0.0f)
        max_w = 0.0f;
    if (max_h != max_h || max_h < 0.0f)
        max_h = 0.0f;

    DWORD packed = brush_pack_bgra(brush);

    if (rt_use_kernel_draw(self))
    {
        if (self->batch_failed || !self->batch)
        {
            self->batch_failed = 1;
            return;
        }
        UINT32 copy_len = string_length;
        if (copy_len > D2D_MAX_TEXT_CHARS)
            copy_len = D2D_MAX_TEXT_CHARS;

        if (copy_len > (D2D_MAX_TEXT_POOL - self->batch->text_used))
        {
            if (self->clip_depth == 0u)
            {
                if (!rt_flush_kernel_batch(self))
                    return;
            }
            else
            {
                self->batch_failed = 1;
                return;
            }
        }
        if (copy_len > (D2D_MAX_TEXT_POOL - self->batch->text_used))
        {
            self->batch_failed = 1;
            return;
        }

        D2dWireCmdC* cmd = rt_alloc_wire_cmd(self);
        if (!cmd)
            return;

        UINT32 offset = self->batch->text_used;
        for (UINT32 i = 0u; i < copy_len; ++i)
        {
            WORD wc = string[i];
            self->batch->text_pool[offset + i] = (wc < 128) ? (char)wc : '?';
        }
        self->batch->text_used += copy_len;

        cmd->kind = D2D_WIRE_DRAW_TEXT;
        cmd->color0 = packed;
        cmd->flags = (is_mono ? D2D_WIRE_FLAG_MONOSPACE : 0u) | ((kernel_align & 0x3u) << D2D_WIRE_FLAG_ALIGN_SHIFT);
        cmd->p0 = d2d_f_to_fx(x0);
        cmd->p1 = d2d_f_to_fx(y0);
        cmd->p2 = d2d_f_to_fx(max_w);
        cmd->p3 = d2d_f_to_fx(max_h);
        cmd->p4 = d2d_f_to_fx(em_size);
        cmd->text_offset = offset;
        cmd->text_length = copy_len;
        return;
    }

    sw_draw_text(self, string, string_length, x0, y0, max_w, max_h, em_size, packed);
}

static void rt_Clear(D2dRtImpl* self, const void* color)
{
    if (!self || !self->bb)
        return;
    DWORD packed = 0xFF000000u;
    if (color)
    {
        const float* c = (const float*)color;
        packed = d2d_color_f_to_argb(c[0], c[1], c[2], c[3]);
    }

    if (rt_use_kernel_draw(self))
    {
        D2dWireCmdC* cmd = rt_alloc_wire_cmd(self);
        if (cmd)
        {
            cmd->kind = D2D_WIRE_CLEAR;
            cmd->color0 = packed;
        }
        return;
    }

    if (!color)
    {
        dx_bb_clear_rgba(self->bb, 0.0f, 0.0f, 0.0f, 1.0f);
        return;
    }
    const float* c = (const float*)color;
    dx_bb_clear_rgba(self->bb, c[0], c[1], c[2], c[3]);
}

static void rt_BeginDraw(D2dRtImpl* self)
{
    if (!self)
        return;
    self->in_draw = 1;
    self->kernel_dirty = 0;
    self->sw_dirty = 0;
    self->clip_depth = 0u;
    self->batch_failed = 0;
    self->sw_clip_depth = 0u;
    if (self->batch)
    {
        self->batch->cmd_count = 0u;
        self->batch->text_used = 0u;
    }
}

static HRESULT rt_EndDraw(D2dRtImpl* self, void* tag1, void* tag2)
{
    (void)tag1;
    (void)tag2;
    if (!self)
        return DX_E_POINTER;

    HRESULT hr = DX_S_OK;
    if (self->use_kernel && self->in_draw)
    {
        if (self->clip_depth != 0u || self->batch_failed)
        {
            hr = DX_E_FAIL;
        }
        else if (self->kernel_dirty)
        {
            if (!rt_sync_kernel_to_bb(self))
                hr = DX_E_FAIL;
        }
    }

    self->in_draw = 0;
    self->kernel_dirty = 0;
    self->sw_dirty = 0;
    self->clip_depth = 0u;
    self->sw_clip_depth = 0u;
    if (self->batch)
    {
        self->batch->cmd_count = 0u;
        self->batch->text_used = 0u;
    }
    if (hr == DX_S_OK && self->bb)
        dx_bb_present(self->bb);
    return hr;
}

static void rt_GetSize(D2dRtImpl* self, void* out)
{
    if (!out)
        return;
    float* s = (float*)out;
    s[0] = (self && self->bb) ? (float)self->bb->width : 0.0f;
    s[1] = (self && self->bb) ? (float)self->bb->height : 0.0f;
}

static void rt_SetTransform(D2dRtImpl* self, const void* matrix)
{
    if (!self || !matrix)
        return;
    dx_memcpy(self->xform, matrix, 24);
}

static void rt_GetTransform(D2dRtImpl* self, void* out)
{
    if (!self || !out)
        return;
    dx_memcpy(out, self->xform, 24);
}

static void rt_FillTriangles(D2dRtImpl* self, const void* triangles, UINT n, void* aa, D2dBrushImpl* brush)
{
    (void)aa;
    if (!self || !self->bb || !triangles || !brush)
        return;
    if (self->use_kernel && self->in_draw)
    {
        if (self->clip_depth != 0u || self->batch_failed)
        {
            self->batch_failed = 1;
            return;
        }
        /* Flush & read back prior kernel draws before rasterising triangles so
         * EndDraw will not overwrite them; switch remainder of frame to SW. */
        if (self->kernel_dirty && !rt_sync_kernel_to_bb(self))
            return;
        self->sw_dirty = 1;
    }
    DWORD packed = brush_pack_bgra(brush);
    const float* p = (const float*)triangles;
    for (UINT t = 0; t < n; ++t)
    {
        const float* tri = p + t * 6;
        int x0 = (int)tri[0], y0 = (int)tri[1];
        int x1 = (int)tri[2], y1 = (int)tri[3];
        int x2 = (int)tri[4], y2 = (int)tri[5];
        dxr_fill_tri(self->bb, x0, y0, x1, y1, x2, y2, packed);
    }
}

static HRESULT rt_HwndResize(D2dRtImpl* self, const void* size)
{
    if (!self || !self->bb || !size)
        return DX_E_POINTER;
    const UINT* s = (const UINT*)size;
    UINT w = s[0], h = s[1];
    HWND hwnd = self->bb->hwnd;
    rt_destroy_kernel_target(self);
    dx_bb_destroy(self->bb);
    self->bb = dx_bb_create(hwnd, w, h);
    if (!self->bb)
        return DX_E_OUTOFMEMORY;
    rt_try_create_kernel_target(self);
    return DX_S_OK;
}

static HWND rt_GetHwnd(D2dRtImpl* self)
{
    return (self && self->bb) ? self->bb->hwnd : NULL;
}

static void* g_rt_vtbl[D2DRT_VTBL_SLOTS];
static void rt_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < D2DRT_VTBL_SLOTS; ++i)
        g_rt_vtbl[i] = DX_HSTUB;
    g_rt_vtbl[0] = (void*)rt_QueryInterface;
    g_rt_vtbl[1] = (void*)rt_AddRef;
    g_rt_vtbl[2] = (void*)rt_Release;
    g_rt_vtbl[3] = (void*)rt_GetFactory;
    g_rt_vtbl[8] = (void*)rt_CreateSolidColorBrush;
    g_rt_vtbl[15] = (void*)rt_DrawLine;
    g_rt_vtbl[16] = (void*)rt_DrawRectangle;
    g_rt_vtbl[17] = (void*)rt_FillRectangle;
    g_rt_vtbl[18] = (void*)rt_DrawRoundedRectangle;
    g_rt_vtbl[19] = (void*)rt_FillRoundedRectangle;
    g_rt_vtbl[20] = (void*)rt_DrawEllipse;
    g_rt_vtbl[21] = (void*)rt_FillEllipse;
    g_rt_vtbl[22] = (void*)rt_DrawGeometry;
    g_rt_vtbl[23] = (void*)rt_FillGeometry;
    g_rt_vtbl[26] = (void*)rt_Clear;
    g_rt_vtbl[27] = (void*)rt_BeginDraw;
    g_rt_vtbl[28] = (void*)rt_EndDraw;
    g_rt_vtbl[29] = (void*)rt_DrawText;
    g_rt_vtbl[30] = (void*)rt_SetTransform;
    g_rt_vtbl[31] = (void*)rt_GetTransform;
    g_rt_vtbl[32] = (void*)rt_GetSize;
    g_rt_vtbl[38] = (void*)rt_FillTriangles;
    g_rt_vtbl[45] = (void*)rt_PushAxisAlignedClip;
    g_rt_vtbl[46] = (void*)rt_PopAxisAlignedClip;
    g_rt_vtbl[47] = (void*)rt_Clear;
    g_rt_vtbl[48] = (void*)rt_BeginDraw;
    g_rt_vtbl[49] = (void*)rt_EndDraw;
    g_rt_vtbl[53] = (void*)rt_GetSize;
    g_rt_vtbl[57] = (void*)rt_HwndResize;
    g_rt_vtbl[58] = (void*)rt_HwndResize;
    g_rt_vtbl[59] = (void*)rt_GetHwnd;
}

static D2dRtImpl* rt_alloc(void* factory, HWND hwnd, UINT w, UINT h)
{
    rt_init_vtbl_once();
    D2dRtImpl* r = (D2dRtImpl*)dx_heap_alloc(sizeof(*r));
    if (!r)
        return NULL;
    dx_memzero(r, sizeof(*r));
    r->lpVtbl = g_rt_vtbl;
    r->refcount = 1;
    r->factory = factory;
    r->xform[0] = 1.0f;
    r->xform[3] = 1.0f;
    r->bb = dx_bb_create(hwnd, w ? w : 320, h ? h : 240);
    if (!r->bb)
    {
        dx_heap_free(r);
        return NULL;
    }
    rt_try_create_kernel_target(r);
    return r;
}

/* ---------------------------------------------------------------- *
 * ID2D1Factory — IUnknown(0..2) + 18 factory methods               *
 *   slot 6  CreateRoundedRectangleGeometry                         *
 *   slot 14 CreateHwndRenderTarget                                 *
 * ---------------------------------------------------------------- */

#define D2DF_VTBL_SLOTS 21

typedef struct D2dFactoryImpl
{
    void* const* lpVtbl;
    ULONG refcount;
} D2dFactoryImpl;

static HRESULT df_QueryInterface(D2dFactoryImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID2D1Factory))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG df_AddRef(D2dFactoryImpl* self)
{
    return ++self->refcount;
}
static ULONG df_Release(D2dFactoryImpl* self)
{
    if (--self->refcount == 0)
    {
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static HRESULT df_CreateRoundedRectangleGeometry(D2dFactoryImpl* self, const void* rounded_rect, void** out)
{
    if (!rounded_rect || !out)
        return DX_E_POINTER;
    D2dRoundedRectGeomImpl* g = geom_rrect_alloc(self, (const float*)rounded_rect);
    if (!g)
    {
        *out = NULL;
        return DX_E_OUTOFMEMORY;
    }
    *out = g;
    return DX_S_OK;
}
/* D2D1_HWND_RENDER_TARGET_PROPERTIES (24B on x64): HWND hwnd; UINT width; UINT height; UINT presentOptions. */
static HRESULT df_CreateHwndRenderTarget(D2dFactoryImpl* self, const void* rt_props, const void* hwnd_props, void** out)
{
    (void)rt_props;
    if (!hwnd_props || !out)
        return DX_E_POINTER;
    const BYTE* p = (const BYTE*)hwnd_props;
    HWND hwnd = *(const HWND*)(p + 0);
    UINT w = *(const UINT*)(p + 8);
    UINT h = *(const UINT*)(p + 12);
    D2dRtImpl* r = rt_alloc(self, hwnd, w, h);
    if (!r)
    {
        *out = NULL;
        return DX_E_OUTOFMEMORY;
    }
    *out = r;
    return DX_S_OK;
}

static void* g_df_vtbl[D2DF_VTBL_SLOTS];
static void df_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < D2DF_VTBL_SLOTS; ++i)
        g_df_vtbl[i] = DX_HSTUB;
    g_df_vtbl[0] = (void*)df_QueryInterface;
    g_df_vtbl[1] = (void*)df_AddRef;
    g_df_vtbl[2] = (void*)df_Release;
    g_df_vtbl[6] = (void*)df_CreateRoundedRectangleGeometry;
    g_df_vtbl[14] = (void*)df_CreateHwndRenderTarget;
}

__declspec(dllexport) HRESULT D2D1CreateFactory(UINT type, REFIID riid, const void* options, void** out)
{
    (void)type;
    (void)riid;
    (void)options;
    dx_gfx_trace(10);
    if (!out)
        return DX_E_POINTER;
    df_init_vtbl_once();
    D2dFactoryImpl* f = (D2dFactoryImpl*)dx_heap_alloc(sizeof(*f));
    if (!f)
    {
        *out = NULL;
        return DX_E_OUTOFMEMORY;
    }
    dx_memzero(f, sizeof(*f));
    f->lpVtbl = g_df_vtbl;
    f->refcount = 1;
    *out = f;
    return DX_S_OK;
}

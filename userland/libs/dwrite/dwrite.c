/*
 * userland/libs/dwrite/dwrite.c — DuetOS DirectWrite (Wave 22 Kernel Bridge).
 *
 * Wires IDWriteTextLayout (`GetMetrics`, `GetLineMetrics`, `HitTestPoint`,
 * `HitTestTextPosition`, `GetOverhangMetrics`, `DetermineMinWidth`) onto
 * kernel `SYS_D2D_CALL` (237) (`MeasureText` / `HitTestText`) backed by
 * `DWriteTextLayout` in `kernel/subsystems/graphics/d2d_dwrite.cpp`, with a
 * graceful local monospace fallback if the syscall is unavailable.
 *
 * Exports:
 *   DWriteCreateFactory
 *
 * Build: tools/build/build-stub-dll.sh (base 0x102D0000).
 */

#include "../dx_shared.h"

/* ---------------------------------------------------------------- *
 * SYS_D2D_CALL (237) ABI mirror (kernel/subsystems/graphics/d2d_syscall.h)
 * ---------------------------------------------------------------- */

#define SYS_D2D_CALL 237

#define D2D_OP_MEASURE_TEXT 5ULL
#define D2D_OP_HIT_TEST_TEXT 6ULL

#define D2D_MAX_TEXT_CHARS 256u
#define D2D_MAX_LINES 32u

#define D2D_TEXT_FLAG_MONOSPACE (1u << 0u)

#define D2D_HITTEST_POINT 0u
#define D2D_HITTEST_TEXT_POSITION 1u

#define DW_E_INSUFFICIENT_BUFFER ((HRESULT)0x8007007AUL)

typedef struct D2dSyscallLineMetricsC
{
    UINT32 start_index;
    UINT32 length;
    UINT32 trailing_ws_length;
    UINT32 newline_length;
    INT width;
    INT width_with_ws;
    INT height;
    INT baseline;
} D2dSyscallLineMetricsC;

typedef struct D2dMeasureTextReqC
{
    UINT64 lines_user_ptr;
    UINT32 max_lines;
    UINT32 text_length;
    INT em_size;
    INT max_width;
    INT max_height;
    UINT32 alignment;
    UINT32 flags;
    UINT32 reserved_in;
    char text[D2D_MAX_TEXT_CHARS];
    INT out_left;
    INT out_top;
    INT out_width;
    INT out_width_with_ws;
    INT out_height;
    UINT32 out_line_count;
    UINT32 out_lines_written;
    INT out_ascent;
    INT out_descent;
    INT out_line_gap;
    INT out_min_width;
    UINT32 reserved_out;
} D2dMeasureTextReqC;

typedef struct D2dHitTestTextReqC
{
    UINT32 mode;
    UINT32 text_length;
    INT em_size;
    INT max_width;
    INT max_height;
    UINT32 alignment;
    UINT32 flags;
    INT point_x;
    INT point_y;
    UINT32 query_position;
    UINT32 query_trailing;
    UINT32 reserved_in;
    char text[D2D_MAX_TEXT_CHARS];
    UINT32 out_text_position;
    UINT32 out_length;
    INT out_left;
    INT out_top;
    INT out_width;
    INT out_height;
    INT out_caret_x;
    INT out_caret_y;
    UINT32 out_line_index;
    UINT32 out_is_trailing;
    UINT32 out_is_inside;
    UINT32 out_valid;
} D2dHitTestTextReqC;

_Static_assert(sizeof(D2dSyscallLineMetricsC) == 32, "D2dSyscallLineMetricsC ABI size");
_Static_assert(sizeof(D2dMeasureTextReqC) == 344, "D2dMeasureTextReqC ABI size");
_Static_assert(sizeof(D2dHitTestTextReqC) == 352, "D2dHitTestTextReqC ABI size");

static inline long long dwrite_sys_call(unsigned long long op, void* req, unsigned long long req_bytes)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)237) /* SYS_D2D_CALL */, "D"((long long)op),
                       "S"((long long)(unsigned long long)req), "d"((long long)req_bytes)
                     : "memory");
    return rv;
}

static inline INT dw_f_to_fx(float v)
{
    if (v != v)
        return 0;
    if (v >= 32767.0f)
        return 2147418112;
    if (v <= -32767.0f)
        return -2147418112;
    return (INT)(v * 65536.0f);
}

static inline float dw_fx_to_f(INT fx)
{
    return (float)fx / 65536.0f;
}

/* Windows DWRITE_TEXT_ALIGNMENT (0=Leading, 1=Trailing, 2=Center, 3=Justified)
 * -> kernel DWriteTextAlignment (0=Leading, 1=Center, 2=Trailing). */
static inline UINT32 dw_win_align_to_kernel(UINT win_align)
{
    if (win_align == 1u)
        return 2u;
    if (win_align == 2u)
        return 1u;
    return 0u;
}

static int dw_utf16_starts_ci(const WORD* ws, const char* ascii_prefix)
{
    if (!ws || !ascii_prefix)
        return 0;
    for (UINT i = 0; ascii_prefix[i] != '\0'; ++i)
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

static int dw_family_is_monospace(const WORD* family)
{
    if (!family)
        return 0;
    return dw_utf16_starts_ci(family, "consolas") || dw_utf16_starts_ci(family, "courier") ||
           dw_utf16_starts_ci(family, "lucida console") || dw_utf16_starts_ci(family, "cascadia mono") ||
           dw_utf16_starts_ci(family, "monospace");
}

/* IID_IDWriteFactory = {b859ee5a-d838-4b5b-a2e8-1adc7d93db48} */
static const DxGuid kIID_IDWriteFactory = {
    0xb859ee5a, 0xd838, 0x4b5b, {0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48}};
/* IID_IDWriteTextFormat = {9c906818-31d7-4fd3-a151-7c5e225db55a} */
static const DxGuid kIID_IDWriteTextFormat = {
    0x9c906818, 0x31d7, 0x4fd3, {0xa1, 0x51, 0x7c, 0x5e, 0x22, 0x5d, 0xb5, 0x5a}};
/* IID_IDWriteTextLayout = {53737037-6d14-410b-9bfe-0b182bb70961} */
static const DxGuid kIID_IDWriteTextLayout = {
    0x53737037, 0x6d14, 0x410b, {0x9b, 0xfe, 0x0b, 0x18, 0x2b, 0xb7, 0x09, 0x61}};

/* ---------------------------------------------------------------- *
 * IDWriteTextLayout — vtable mirrors Windows SDK dwrite.h order.   *
 *   0..2  IUnknown                                                 *
 *   3     SetTextAlignment                                         *
 *   11    GetTextAlignment                                         *
 *   18    GetLineSpacing, 25 GetFontSize                           *
 *   28    SetMaxWidth, 29 SetMaxHeight                             *
 *   42    GetMaxWidth, 43 GetMaxHeight                             *
 *   59    GetLineMetrics, 60 GetMetrics, 61 GetOverhangMetrics,    *
 *   63    DetermineMinWidth,                                       *
 *   64    HitTestPoint, 65 HitTestTextPosition                     *
 * ---------------------------------------------------------------- */

#define DW_LAYOUT_VTBL_SLOTS 70

#define DW_MAX_FAMILY_NAME 64u

typedef struct DwLayoutImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    float max_w, max_h;
    float font_size;
    UINT text_len;
    UINT utf8_len;
    UINT win_text_align;
    int monospace;
    UINT32 family_len;
    WORD family_name[DW_MAX_FAMILY_NAME];
    char utf8_text[D2D_MAX_TEXT_CHARS + 1u];
} DwLayoutImpl;

static HRESULT layout_QueryInterface(DwLayoutImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IDWriteTextLayout))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG layout_AddRef(DwLayoutImpl* self)
{
    return ++self->refcount;
}
static ULONG layout_Release(DwLayoutImpl* self)
{
    if (--self->refcount == 0)
    {
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static HRESULT layout_SetTextAlignment(DwLayoutImpl* self, UINT align)
{
    if (!self)
        return DX_E_POINTER;
    self->win_text_align = align;
    return DX_S_OK;
}
static UINT layout_GetTextAlignment(DwLayoutImpl* self)
{
    return self ? self->win_text_align : 0u;
}
/* IDWriteTextFormat::GetLineSpacing (slot 18), shared by the format and the
 * layout (which derives from it). Neither object supports SetLineSpacing,
 * so this reports the creation default every DirectWrite object starts
 * with: DWRITE_LINE_SPACING_METHOD_DEFAULT (0), lineSpacing 0, baseline 0. */
static HRESULT dw_GetLineSpacing(void* self, UINT* method, float* spacing, float* baseline)
{
    if (!self || !method || !spacing || !baseline)
        return DX_E_POINTER;
    *method = 0u;
    *spacing = 0.0f;
    *baseline = 0.0f;
    return DX_S_OK;
}
static float layout_GetFontSize(DwLayoutImpl* self)
{
    return self ? self->font_size : 12.0f;
}
static UINT32 layout_GetFontFamilyNameLength(DwLayoutImpl* self)
{
    return self ? self->family_len : 0u;
}
static HRESULT layout_GetFontFamilyName(DwLayoutImpl* self, WORD* name_buf, UINT32 name_size)
{
    if (!self || !name_buf)
        return DX_E_POINTER;
    if (name_size == 0u || name_size <= self->family_len)
        return DW_E_INSUFFICIENT_BUFFER;
    for (UINT32 i = 0u; i < self->family_len; ++i)
        name_buf[i] = self->family_name[i];
    name_buf[self->family_len] = 0u;
    return DX_S_OK;
}
static HRESULT layout_SetMaxWidth(DwLayoutImpl* self, float w)
{
    if (!self)
        return DX_E_POINTER;
    if (w != w || w < 0.0f)
        return DX_E_INVALIDARG;
    self->max_w = w;
    return DX_S_OK;
}
static HRESULT layout_SetMaxHeight(DwLayoutImpl* self, float h)
{
    if (!self)
        return DX_E_POINTER;
    if (h != h || h < 0.0f)
        return DX_E_INVALIDARG;
    self->max_h = h;
    return DX_S_OK;
}
static float layout_GetMaxWidth(DwLayoutImpl* self)
{
    return self->max_w;
}
static float layout_GetMaxHeight(DwLayoutImpl* self)
{
    return self->max_h;
}

static float layout_cell_w(const DwLayoutImpl* self)
{
    const float fs = self->font_size > 0.0f ? self->font_size : 12.0f;
    return fs * 0.6f;
}
static float layout_cell_h(const DwLayoutImpl* self)
{
    const float fs = self->font_size > 0.0f ? self->font_size : 12.0f;
    return fs * 1.2f;
}

static void layout_fill_measure_req(const DwLayoutImpl* self, D2dMeasureTextReqC* req, D2dSyscallLineMetricsC* lines,
                                    UINT32 max_lines)
{
    dx_memzero(req, sizeof(*req));
    req->lines_user_ptr = lines ? (UINT64)(unsigned long long)lines : 0ULL;
    req->max_lines = lines ? max_lines : 0u;
    req->text_length = self->utf8_len;
    req->em_size = dw_f_to_fx(self->font_size > 0.0f ? self->font_size : 12.0f);
    req->max_width = dw_f_to_fx(self->max_w);
    req->max_height = dw_f_to_fx(self->max_h);
    req->alignment = dw_win_align_to_kernel(self->win_text_align);
    req->flags = self->monospace ? D2D_TEXT_FLAG_MONOSPACE : 0u;
    if (self->utf8_len > 0u)
        dx_memcpy(req->text, self->utf8_text, self->utf8_len);
}

static HRESULT layout_GetLineMetrics(DwLayoutImpl* self, void* line_metrics, UINT32 max_line_count,
                                     UINT32* actual_line_count)
{
    if (!self || !actual_line_count)
        return DX_E_POINTER;

    D2dMeasureTextReqC req;
    D2dSyscallLineMetricsC klines[D2D_MAX_LINES];
    layout_fill_measure_req(self, &req, klines, D2D_MAX_LINES);

    if (dwrite_sys_call(D2D_OP_MEASURE_TEXT, &req, sizeof(req)) == 0 && req.out_line_count > 0u)
    {
        *actual_line_count = req.out_line_count;
        if (!line_metrics || max_line_count < req.out_line_count)
        {
            UINT32 ncopy = (line_metrics && max_line_count < req.out_lines_written) ? max_line_count : 0u;
            for (UINT32 i = 0u; i < ncopy; ++i)
            {
                BYTE* dst = (BYTE*)line_metrics + (SIZE_T)i * 24u;
                *(UINT32*)(dst + 0) = klines[i].length;
                *(UINT32*)(dst + 4) = klines[i].trailing_ws_length;
                *(UINT32*)(dst + 8) = klines[i].newline_length;
                *(float*)(dst + 12) = dw_fx_to_f(klines[i].height);
                *(float*)(dst + 16) = dw_fx_to_f(klines[i].baseline);
                *(INT*)(dst + 20) = 0;
            }
            return DW_E_INSUFFICIENT_BUFFER;
        }
        UINT32 count = req.out_lines_written;
        for (UINT32 i = 0u; i < count; ++i)
        {
            BYTE* dst = (BYTE*)line_metrics + (SIZE_T)i * 24u;
            *(UINT32*)(dst + 0) = klines[i].length;
            *(UINT32*)(dst + 4) = klines[i].trailing_ws_length;
            *(UINT32*)(dst + 8) = klines[i].newline_length;
            *(float*)(dst + 12) = dw_fx_to_f(klines[i].height);
            *(float*)(dst + 16) = dw_fx_to_f(klines[i].baseline);
            *(INT*)(dst + 20) = 0;
        }
        return DX_S_OK;
    }

    /* Local monospace single-line fallback. */
    *actual_line_count = 1u;
    if (!line_metrics || max_line_count < 1u)
        return DW_E_INSUFFICIENT_BUFFER;
    BYTE* dst = (BYTE*)line_metrics;
    float lh = layout_cell_h(self);
    *(UINT32*)(dst + 0) = self->text_len;
    *(UINT32*)(dst + 4) = 0u;
    *(UINT32*)(dst + 8) = 0u;
    *(float*)(dst + 12) = lh;
    *(float*)(dst + 16) = lh * 0.8f;
    *(INT*)(dst + 20) = 0;
    return DX_S_OK;
}

static HRESULT layout_GetMetrics(DwLayoutImpl* self, void* metrics)
{
    if (!self || !metrics)
        return DX_E_POINTER;
    dx_memzero(metrics, 36);

    D2dMeasureTextReqC req;
    layout_fill_measure_req(self, &req, NULL, 0u);
    if (dwrite_sys_call(D2D_OP_MEASURE_TEXT, &req, sizeof(req)) == 0 && req.out_line_count > 0u)
    {
        *(float*)((BYTE*)metrics + 0) = dw_fx_to_f(req.out_left);
        *(float*)((BYTE*)metrics + 4) = dw_fx_to_f(req.out_top);
        *(float*)((BYTE*)metrics + 8) = dw_fx_to_f(req.out_width);
        *(float*)((BYTE*)metrics + 12) = dw_fx_to_f(req.out_width_with_ws);
        *(float*)((BYTE*)metrics + 16) = dw_fx_to_f(req.out_height);
        *(float*)((BYTE*)metrics + 20) = self->max_w;
        *(float*)((BYTE*)metrics + 24) = self->max_h;
        *(UINT*)((BYTE*)metrics + 28) = 1u;
        *(UINT*)((BYTE*)metrics + 32) = req.out_line_count;
        return DX_S_OK;
    }

    /* Local monospace fallback. */
    float approx_w = (float)self->text_len * layout_cell_w(self);
    float approx_h = layout_cell_h(self);
    if (self->max_w > 0.0f && approx_w > self->max_w)
        approx_w = self->max_w;
    *(float*)((BYTE*)metrics + 8) = approx_w;
    *(float*)((BYTE*)metrics + 12) = approx_w;
    *(float*)((BYTE*)metrics + 16) = approx_h;
    *(float*)((BYTE*)metrics + 20) = self->max_w;
    *(float*)((BYTE*)metrics + 24) = self->max_h;
    *(UINT*)((BYTE*)metrics + 28) = 1u;
    *(UINT*)((BYTE*)metrics + 32) = 1u;
    return DX_S_OK;
}

static HRESULT layout_GetOverhangMetrics(DwLayoutImpl* self, void* overhangs)
{
    if (!self || !overhangs)
        return DX_E_POINTER;

    float box_l = 0.0f;
    float box_t = 0.0f;
    float box_w = (float)self->text_len * layout_cell_w(self);
    float box_h = layout_cell_h(self);

    D2dMeasureTextReqC req;
    layout_fill_measure_req(self, &req, NULL, 0u);
    if (dwrite_sys_call(D2D_OP_MEASURE_TEXT, &req, sizeof(req)) == 0 && req.out_line_count > 0u)
    {
        box_l = dw_fx_to_f(req.out_left);
        box_t = dw_fx_to_f(req.out_top);
        box_w = dw_fx_to_f(req.out_width);
        box_h = dw_fx_to_f(req.out_height);
    }

    float* ov = (float*)overhangs;
    ov[0] = -box_l;
    ov[1] = -box_t;
    ov[2] = (box_l + box_w) - self->max_w;
    ov[3] = (box_t + box_h) - self->max_h;
    return DX_S_OK;
}

static HRESULT layout_DetermineMinWidth(DwLayoutImpl* self, float* min_width)
{
    if (!self || !min_width)
        return DX_E_POINTER;

    D2dMeasureTextReqC req;
    layout_fill_measure_req(self, &req, NULL, 0u);
    if (dwrite_sys_call(D2D_OP_MEASURE_TEXT, &req, sizeof(req)) == 0)
    {
        *min_width = dw_fx_to_f(req.out_min_width);
        return DX_S_OK;
    }

    *min_width = (self->text_len > 0u) ? layout_cell_w(self) : 0.0f;
    return DX_S_OK;
}

static HRESULT layout_HitTestPoint(DwLayoutImpl* self, float point_x, float point_y, int* is_trailing, int* is_inside,
                                   void* metrics)
{
    if (!self || !is_trailing || !is_inside || !metrics)
        return DX_E_POINTER;

    D2dHitTestTextReqC req;
    dx_memzero(&req, sizeof(req));
    req.mode = D2D_HITTEST_POINT;
    req.text_length = self->utf8_len;
    req.em_size = dw_f_to_fx(self->font_size > 0.0f ? self->font_size : 12.0f);
    req.max_width = dw_f_to_fx(self->max_w);
    req.max_height = dw_f_to_fx(self->max_h);
    req.alignment = dw_win_align_to_kernel(self->win_text_align);
    req.flags = self->monospace ? D2D_TEXT_FLAG_MONOSPACE : 0u;
    req.point_x = dw_f_to_fx(point_x);
    req.point_y = dw_f_to_fx(point_y);
    if (self->utf8_len > 0u)
        dx_memcpy(req.text, self->utf8_text, self->utf8_len);

    if (dwrite_sys_call(D2D_OP_HIT_TEST_TEXT, &req, sizeof(req)) == 0 && req.out_valid != 0u)
    {
        *is_trailing = req.out_is_trailing ? 1 : 0;
        *is_inside = req.out_is_inside ? 1 : 0;
        dx_memzero(metrics, 36);
        *(UINT*)((BYTE*)metrics + 0) = req.out_text_position;
        *(UINT*)((BYTE*)metrics + 4) = req.out_length;
        *(float*)((BYTE*)metrics + 8) = dw_fx_to_f(req.out_left);
        *(float*)((BYTE*)metrics + 12) = dw_fx_to_f(req.out_top);
        *(float*)((BYTE*)metrics + 16) = dw_fx_to_f(req.out_width);
        *(float*)((BYTE*)metrics + 20) = dw_fx_to_f(req.out_height);
        *(UINT*)((BYTE*)metrics + 24) = 0u;
        *(int*)((BYTE*)metrics + 28) = (self->utf8_len > 0u) ? 1 : 0;
        *(int*)((BYTE*)metrics + 32) = 0;
        return DX_S_OK;
    }

    /* Local monospace fallback. */
    const float cw = layout_cell_w(self);
    const float ch = layout_cell_h(self);
    int col = 0;
    if (cw > 0.0f && point_x > 0.0f)
        col = (int)(point_x / cw);
    if (col < 0)
        col = 0;
    if ((UINT)col > self->text_len)
        col = (int)self->text_len;
    const float cell_left = (float)col * cw;
    *is_trailing = (point_x > cell_left + cw * 0.5f) ? 1 : 0;
    const int has_text = (self->text_len > 0u);
    *is_inside = (has_text && point_x >= 0.0f && point_y >= 0.0f && point_y < ch && (UINT)col < self->text_len) ? 1 : 0;

    dx_memzero(metrics, 36);
    *(UINT*)((BYTE*)metrics + 0) = (UINT)col;
    *(UINT*)((BYTE*)metrics + 4) = ((UINT)col < self->text_len) ? 1u : 0u;
    *(float*)((BYTE*)metrics + 8) = cell_left;
    *(float*)((BYTE*)metrics + 12) = 0.0f;
    *(float*)((BYTE*)metrics + 16) = cw;
    *(float*)((BYTE*)metrics + 20) = ch;
    *(UINT*)((BYTE*)metrics + 24) = 0u;
    *(int*)((BYTE*)metrics + 28) = has_text ? 1 : 0;
    *(int*)((BYTE*)metrics + 32) = 0;
    return DX_S_OK;
}

static HRESULT layout_HitTestTextPosition(DwLayoutImpl* self, UINT32 text_pos, int is_trailing, float* point_x,
                                          float* point_y, void* metrics)
{
    if (!self || !point_x || !point_y || !metrics)
        return DX_E_POINTER;

    D2dHitTestTextReqC req;
    dx_memzero(&req, sizeof(req));
    req.mode = D2D_HITTEST_TEXT_POSITION;
    req.text_length = self->utf8_len;
    req.em_size = dw_f_to_fx(self->font_size > 0.0f ? self->font_size : 12.0f);
    req.max_width = dw_f_to_fx(self->max_w);
    req.max_height = dw_f_to_fx(self->max_h);
    req.alignment = dw_win_align_to_kernel(self->win_text_align);
    req.flags = self->monospace ? D2D_TEXT_FLAG_MONOSPACE : 0u;
    req.query_position = text_pos;
    req.query_trailing = is_trailing ? 1u : 0u;
    if (self->utf8_len > 0u)
        dx_memcpy(req.text, self->utf8_text, self->utf8_len);

    if (dwrite_sys_call(D2D_OP_HIT_TEST_TEXT, &req, sizeof(req)) == 0 && req.out_valid != 0u)
    {
        *point_x = dw_fx_to_f(req.out_caret_x);
        *point_y = dw_fx_to_f(req.out_caret_y);
        dx_memzero(metrics, 36);
        *(UINT*)((BYTE*)metrics + 0) = req.out_text_position;
        *(UINT*)((BYTE*)metrics + 4) = req.out_length;
        *(float*)((BYTE*)metrics + 8) = dw_fx_to_f(req.out_left);
        *(float*)((BYTE*)metrics + 12) = dw_fx_to_f(req.out_top);
        *(float*)((BYTE*)metrics + 16) = dw_fx_to_f(req.out_width);
        *(float*)((BYTE*)metrics + 20) = dw_fx_to_f(req.out_height);
        *(UINT*)((BYTE*)metrics + 24) = 0u;
        *(int*)((BYTE*)metrics + 28) = (req.out_length > 0u) ? 1 : 0;
        *(int*)((BYTE*)metrics + 32) = 0;
        return DX_S_OK;
    }

    /* Local monospace fallback. */
    const float cw = layout_cell_w(self);
    const float ch = layout_cell_h(self);
    UINT pos = text_pos;
    if (pos > self->text_len)
        pos = self->text_len;
    float left = (float)pos * cw;
    *point_x = (is_trailing && pos < self->text_len) ? (left + cw) : left;
    *point_y = 0.0f;

    dx_memzero(metrics, 36);
    *(UINT*)((BYTE*)metrics + 0) = pos;
    *(UINT*)((BYTE*)metrics + 4) = (pos < self->text_len) ? 1u : 0u;
    *(float*)((BYTE*)metrics + 8) = left;
    *(float*)((BYTE*)metrics + 12) = 0.0f;
    *(float*)((BYTE*)metrics + 16) = (pos < self->text_len) ? cw : 0.0f;
    *(float*)((BYTE*)metrics + 20) = ch;
    *(UINT*)((BYTE*)metrics + 24) = 0u;
    *(int*)((BYTE*)metrics + 28) = (pos < self->text_len) ? 1 : 0;
    *(int*)((BYTE*)metrics + 32) = 0;
    return DX_S_OK;
}

static void* g_layout_vtbl[DW_LAYOUT_VTBL_SLOTS];
static void layout_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < DW_LAYOUT_VTBL_SLOTS; ++i)
        g_layout_vtbl[i] = DX_HSTUB;
    g_layout_vtbl[0] = (void*)layout_QueryInterface;
    g_layout_vtbl[1] = (void*)layout_AddRef;
    g_layout_vtbl[2] = (void*)layout_Release;
    g_layout_vtbl[3] = (void*)layout_SetTextAlignment;
    g_layout_vtbl[11] = (void*)layout_GetTextAlignment;
    g_layout_vtbl[18] = (void*)dw_GetLineSpacing;
    g_layout_vtbl[25] = (void*)layout_GetFontSize;
    g_layout_vtbl[20] = (void*)layout_GetFontFamilyNameLength;
    g_layout_vtbl[21] = (void*)layout_GetFontFamilyName;
    g_layout_vtbl[28] = (void*)layout_SetMaxWidth;
    g_layout_vtbl[29] = (void*)layout_SetMaxHeight;
    g_layout_vtbl[42] = (void*)layout_GetMaxWidth;
    g_layout_vtbl[43] = (void*)layout_GetMaxHeight;
    g_layout_vtbl[59] = (void*)layout_GetLineMetrics;
    g_layout_vtbl[60] = (void*)layout_GetMetrics;
    g_layout_vtbl[61] = (void*)layout_GetOverhangMetrics;
    g_layout_vtbl[63] = (void*)layout_DetermineMinWidth;
    g_layout_vtbl[64] = (void*)layout_HitTestPoint;
    g_layout_vtbl[65] = (void*)layout_HitTestTextPosition;
}

static DwLayoutImpl* layout_alloc(const WORD* str, UINT text_len, float w, float h, float font_size,
                                  UINT win_text_align, int monospace, const WORD* family, UINT32 family_len)
{
    layout_init_vtbl_once();
    DwLayoutImpl* l = (DwLayoutImpl*)dx_heap_alloc(sizeof(*l));
    if (!l)
        return NULL;
    dx_memzero(l, sizeof(*l));
    l->lpVtbl = g_layout_vtbl;
    l->refcount = 1;
    l->max_w = w;
    l->max_h = h;
    l->font_size = font_size;
    l->text_len = text_len;
    l->win_text_align = win_text_align;
    l->monospace = monospace;
    if (family && family_len > 0u)
    {
        UINT32 fl = (family_len >= DW_MAX_FAMILY_NAME) ? (DW_MAX_FAMILY_NAME - 1u) : family_len;
        for (UINT32 i = 0u; i < fl; ++i)
            l->family_name[i] = family[i];
        l->family_name[fl] = 0u;
        l->family_len = fl;
    }
    if (str && text_len > 0u)
    {
        UINT n = (text_len > D2D_MAX_TEXT_CHARS) ? D2D_MAX_TEXT_CHARS : text_len;
        for (UINT i = 0u; i < n; ++i)
        {
            WORD wc = str[i];
            l->utf8_text[i] = (wc < 128) ? (char)wc : '?';
        }
        l->utf8_text[n] = '\0';
        l->utf8_len = n;
    }
    return l;
}

/* ---------------------------------------------------------------- *
 * IDWriteTextFormat — IUnknown(0..2) + 21 methods                  *
 *   slot 3  SetTextAlignment                                       *
 *   slot 11 GetTextAlignment                                       *
 *   slot 18 GetLineSpacing                                         *
 *   slot 20 GetFontFamilyNameLength                                *
 *   slot 21 GetFontFamilyName                                      *
 *   slot 25 GetFontSize                                            *
 * IDWriteTextFormat has 28 methods (0..27, last GetLocaleName); the *
 * slot numbers match the SDK dwrite.h order (checked against the    *
 * mingw-w64 dwrite.h vtable offsets).                               *
 * ---------------------------------------------------------------- */

#define DWFMT_VTBL_SLOTS 28

typedef struct DwFormatImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    float font_size;
    UINT win_text_align;
    int monospace;
    UINT32 family_len;
    WORD family_name[DW_MAX_FAMILY_NAME];
} DwFormatImpl;

static HRESULT fmt_QueryInterface(DwFormatImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IDWriteTextFormat))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG fmt_AddRef(DwFormatImpl* self)
{
    return ++self->refcount;
}
static ULONG fmt_Release(DwFormatImpl* self)
{
    if (--self->refcount == 0)
    {
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static HRESULT fmt_SetTextAlignment(DwFormatImpl* self, UINT align)
{
    if (!self)
        return DX_E_POINTER;
    self->win_text_align = align;
    return DX_S_OK;
}
static UINT fmt_GetTextAlignment(DwFormatImpl* self)
{
    return self ? self->win_text_align : 0u;
}
static float fmt_GetFontSize(DwFormatImpl* self)
{
    return self->font_size;
}
static UINT32 fmt_GetFontFamilyNameLength(DwFormatImpl* self)
{
    return self ? self->family_len : 0u;
}
static HRESULT fmt_GetFontFamilyName(DwFormatImpl* self, WORD* name_buf, UINT32 name_size)
{
    if (!self || !name_buf)
        return DX_E_POINTER;
    if (name_size == 0u || name_size <= self->family_len)
        return DW_E_INSUFFICIENT_BUFFER;
    for (UINT32 i = 0u; i < self->family_len; ++i)
        name_buf[i] = self->family_name[i];
    name_buf[self->family_len] = 0u;
    return DX_S_OK;
}

static void* g_fmt_vtbl[DWFMT_VTBL_SLOTS];
static void fmt_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < DWFMT_VTBL_SLOTS; ++i)
        g_fmt_vtbl[i] = DX_HSTUB;
    g_fmt_vtbl[0] = (void*)fmt_QueryInterface;
    g_fmt_vtbl[1] = (void*)fmt_AddRef;
    g_fmt_vtbl[2] = (void*)fmt_Release;
    g_fmt_vtbl[3] = (void*)fmt_SetTextAlignment;
    g_fmt_vtbl[11] = (void*)fmt_GetTextAlignment;
    g_fmt_vtbl[18] = (void*)dw_GetLineSpacing;
    g_fmt_vtbl[20] = (void*)fmt_GetFontFamilyNameLength;
    g_fmt_vtbl[21] = (void*)fmt_GetFontFamilyName;
    g_fmt_vtbl[25] = (void*)fmt_GetFontSize;
}

static DwFormatImpl* fmt_alloc(float size, int monospace, const WORD* family)
{
    fmt_init_vtbl_once();
    DwFormatImpl* f = (DwFormatImpl*)dx_heap_alloc(sizeof(*f));
    if (!f)
        return NULL;
    dx_memzero(f, sizeof(*f));
    f->lpVtbl = g_fmt_vtbl;
    f->refcount = 1;
    f->font_size = size;
    f->monospace = monospace;
    if (family)
    {
        UINT32 fl = 0u;
        while (fl + 1u < DW_MAX_FAMILY_NAME && family[fl] != 0)
        {
            f->family_name[fl] = family[fl];
            ++fl;
        }
        f->family_name[fl] = 0u;
        f->family_len = fl;
    }
    return f;
}

/* ---------------------------------------------------------------- *
 * IDWriteFactory — IUnknown(0..2) + 17 methods                     *
 *   slot 15 CreateTextFormat                                       *
 *   slot 18 CreateTextLayout                                       *
 * ---------------------------------------------------------------- */

#define DWF_VTBL_SLOTS 20

typedef struct DwFactoryImpl
{
    void* const* lpVtbl;
    ULONG refcount;
} DwFactoryImpl;

static HRESULT dwf_QueryInterface(DwFactoryImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IDWriteFactory))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG dwf_AddRef(DwFactoryImpl* self)
{
    return ++self->refcount;
}
static ULONG dwf_Release(DwFactoryImpl* self)
{
    if (--self->refcount == 0)
    {
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static HRESULT dwf_CreateTextFormat(DwFactoryImpl* self, const void* family, void* coll, UINT weight, UINT style,
                                    UINT stretch, float size, const void* locale, void** out)
{
    (void)self;
    (void)coll;
    (void)weight;
    (void)style;
    (void)stretch;
    (void)locale;
    if (!out)
        return DX_E_POINTER;
    int mono = dw_family_is_monospace((const WORD*)family);
    DwFormatImpl* f = fmt_alloc(size, mono, (const WORD*)family);
    if (!f)
    {
        *out = NULL;
        return DX_E_OUTOFMEMORY;
    }
    *out = f;
    return DX_S_OK;
}
static HRESULT dwf_CreateTextLayout(DwFactoryImpl* self, const void* str, UINT n, void* fmt, float max_w, float max_h,
                                    void** out)
{
    (void)self;
    if (!out)
        return DX_E_POINTER;
    float fs = 12.0f;
    UINT align = 0u;
    int mono = 0;
    const WORD* fam = NULL;
    UINT32 fam_len = 0u;
    if (fmt)
    {
        DwFormatImpl* fimpl = (DwFormatImpl*)fmt;
        if (fimpl->font_size > 0.0f)
            fs = fimpl->font_size;
        align = fimpl->win_text_align;
        mono = fimpl->monospace;
        fam = fimpl->family_name;
        fam_len = fimpl->family_len;
    }
    DwLayoutImpl* l = layout_alloc((const WORD*)str, n, max_w, max_h, fs, align, mono, fam, fam_len);
    if (!l)
    {
        *out = NULL;
        return DX_E_OUTOFMEMORY;
    }
    *out = l;
    return DX_S_OK;
}

static void* g_dwf_vtbl[DWF_VTBL_SLOTS];
static void dwf_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < DWF_VTBL_SLOTS; ++i)
        g_dwf_vtbl[i] = DX_HSTUB;
    g_dwf_vtbl[0] = (void*)dwf_QueryInterface;
    g_dwf_vtbl[1] = (void*)dwf_AddRef;
    g_dwf_vtbl[2] = (void*)dwf_Release;
    g_dwf_vtbl[15] = (void*)dwf_CreateTextFormat;
    g_dwf_vtbl[18] = (void*)dwf_CreateTextLayout;
}

__declspec(dllexport) HRESULT DWriteCreateFactory(UINT type, REFIID riid, void** out)
{
    (void)type;
    (void)riid;
    dx_gfx_trace(11);
    if (!out)
        return DX_E_POINTER;
    dwf_init_vtbl_once();
    DwFactoryImpl* f = (DwFactoryImpl*)dx_heap_alloc(sizeof(*f));
    if (!f)
    {
        *out = NULL;
        return DX_E_OUTOFMEMORY;
    }
    dx_memzero(f, sizeof(*f));
    f->lpVtbl = g_dwf_vtbl;
    f->refcount = 1;
    *out = f;
    return DX_S_OK;
}

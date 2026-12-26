/* g-win-draw: the kernel's Direct2D renderer took targets of at most 256 x 256,
 * so every real window was drawn by d2d1.dll's fallback: no anti-aliasing, a
 * 5 x 7 pixel font, square corners. Kernel targets then used the same 5 x 7
 * font, squeezed until letters lost their stems. Runs the shipping d2d1.c against the
 * shipping kernel handler (gwd_d2d_kernel.cpp) for a window of 800 x 600. */
#include "w2a_c_check.h"

#include <stdlib.h>
#include <string.h>

#define dx_heap_alloc dxreal_heap_alloc
#define dx_heap_free dxreal_heap_free
#define dx_bb_create dxreal_bb_create
#define dx_bb_destroy dxreal_bb_destroy
#define dx_bb_present dxreal_bb_present
#include "../../userland/libs/dx_shared.h"
#undef dx_heap_alloc
#undef dx_heap_free
#undef dx_bb_create
#undef dx_bb_destroy
#undef dx_bb_present

static int g_live = 0, g_presents = 0, g_present_result = 1;
static void* dx_heap_alloc(SIZE_T n)
{
    ++g_live;
    return malloc(n);
}
static void dx_heap_free(void* p)
{
    g_live -= p != NULL;
    free(p);
}
static DxBackBuffer* dx_bb_create(HWND hwnd, UINT w, UINT h)
{
    DxBackBuffer* bb = (DxBackBuffer*)calloc(1, sizeof(*bb));
    bb->width = w;
    bb->height = h;
    bb->pitch_bytes = w * 4;
    bb->buffer_bytes = w * h * 4;
    bb->pixels = (BYTE*)calloc(1, bb->buffer_bytes);
    bb->hwnd = hwnd;
    ++g_live;
    return bb;
}
static void dx_bb_destroy(DxBackBuffer* bb)
{
    free(bb->pixels);
    free(bb);
    --g_live;
}
static int dx_bb_present(const DxBackBuffer* bb)
{
    (void)bb;
    ++g_presents;
    return g_present_result;
}

extern unsigned long long g_gwd_d2d_bytes_read;
extern unsigned g_gwd_d2d_glyphs, g_gwd_d2d_failed_batches;
extern long long gwd_d2d_kernel(unsigned long long op, void* req, unsigned long long bytes);
extern void gwd_d2d_set_pid(unsigned long long pid);
extern void gwd_d2d_reap(unsigned long long pid);
extern unsigned gwd_d2d_live(void);
extern int gwd_d2d_load_fonts(void);
#define d2d_sys_call gwd_d2d_kernel

#define DUETOS_D2D1_HOST_TEST 1
#define __declspec(x)
#include "../../userland/libs/d2d1/d2d1.c"
#undef __declspec

static DWORD at(const D2dRtImpl* rt, int x, int y)
{
    return ((const DWORD*)rt->bb->pixels)[y * (int)rt->bb->width + x];
}

/* Bounding rows and pixel count of everything that is not `bg` in columns [x0, x1). */
static int ink(const D2dRtImpl* rt, int x0, int x1, DWORD bg, int* top, int* bottom)
{
    int n = 0;
    *top = -1;
    *bottom = -1;
    for (int y = 0; y < (int)rt->bb->height; ++y)
        for (int x = x0; x < x1; ++x)
            if (at(rt, x, y) != bg)
            {
                ++n;
                *top = *top < 0 ? y : *top;
                *bottom = y;
            }
    return n;
}

/* ---- Text -------------------------------------------------------------- */

/* A text format that knows its size only (IDWriteTextFormat::GetFontSize, slot 25). */
static float g_font_size = 12.0f;
static float format_size(void* self)
{
    (void)self;
    return g_font_size;
}

/* One line of black text on white at (x, 20). */
static void draw_text(D2dRtImpl* rt, const WORD* text, UINT n, float x)
{
    static void* vtbl[28];
    static void** format = vtbl;
    vtbl[25] = (void*)format_size;
    const float white[4] = {1, 1, 1, 1}, black[4] = {0, 0, 0, 1}, layout[4] = {x, 20, 780, 200};
    void* brush = NULL;
    rt_CreateSolidColorBrush(rt, black, NULL, &brush);
    rt_BeginDraw(rt);
    rt_Clear(rt, white);
    rt_DrawText(rt, text, n, &format, layout, (D2dBrushImpl*)brush, 0, 0);
    W2A_EXPECT(rt_EndDraw(rt, NULL, NULL) == DX_S_OK);
    brush_Release((D2dBrushImpl*)brush);
}

/* Black in a column: 1 for each pixel covered completely. */
static double column_ink(const D2dRtImpl* rt, int x)
{
    double sum = 0;
    for (int y = 0; y < 200; ++y)
        sum += (255.0 - (double)(at(rt, x, y) & 0xFFu)) / 255.0;
    return sum;
}

static double text_ink(const D2dRtImpl* rt)
{
    double sum = 0;
    for (int x = 0; x < (int)rt->bb->width; ++x)
        sum += column_ink(rt, x);
    return sum;
}

static int near(double a, double b, double by)
{
    return a - b <= by && b - a <= by;
}

static float text_width(const WORD* text, UINT n)
{
    D2dMeasureTextReqC req;
    memset(&req, 0, sizeof(req));
    req.text_length = n;
    req.em_size = (INT)(g_font_size * 65536.0f);
    for (UINT i = 0; i < n; ++i)
        req.text[i] = (char)text[i];
    W2A_EXPECT(gwd_d2d_kernel(D2D_OP_MEASURE_TEXT, &req, sizeof(req)) == 0);
    return (float)req.out_box[3] / 65536.0f; /* width with trailing spaces */
}

/* Letters of one word stand apart: next to the pen position of each there is an almost clear column. */
static void test_letters_apart(D2dRtImpl* rt, WORD letter)
{
    const WORD word[4] = {letter, letter, letter, letter};
    draw_text(rt, word, 4, 20.0f);
    const float advance = text_width(word, 4) / 4.0f;
    for (int k = 1; k < 4; ++k)
    {
        const int pen = (int)(20.0f + advance * (float)k);
        double least = 100;
        for (int x = pen - 1; x <= pen + 1; ++x)
            least = column_ink(rt, x) < least ? column_ink(rt, x) : least;
        W2A_EXPECT(least < 2.0);
    }
}

/* A slim letter keeps its stem wherever it stands: two columns side by side
 * hold most of its height, and the amount of black does not depend on the
 * fraction of a pixel it starts at. */
static void test_stem(D2dRtImpl* rt, WORD letter)
{
    double first = 0;
    for (int phase = 0; phase < 16; ++phase)
    {
        double tallest = 0;
        draw_text(rt, &letter, 1, 20.0f + (float)phase / 16.0f);
        for (int x = 18; x < 32; ++x)
        {
            const double n = column_ink(rt, x) + column_ink(rt, x + 1);
            tallest = n > tallest ? n : tallest;
        }
        W2A_EXPECT(tallest >= 6.0);
        const double all = text_ink(rt);
        first = phase == 0 ? all : first;
        W2A_EXPECT(near(all, first, first * 0.03));
    }
}

/* Each letter of a line adds as much black as it has on its own. */
static void test_line_of_text(D2dRtImpl* rt)
{
    static const char kLine[] = "Direct2D lazy window, jumping 1171 illicit fjords";
    WORD line[sizeof(kLine) - 1];
    double before = 0;
    for (UINT i = 0; i < sizeof(kLine) - 1; ++i)
        line[i] = (WORD)kLine[i];
    for (UINT i = 0; i < sizeof(kLine) - 1; ++i)
    {
        draw_text(rt, line + i, 1, 20.0f);
        const double alone = text_ink(rt);
        draw_text(rt, line, i + 1, 20.0f);
        const double now = text_ink(rt);
        W2A_EXPECT(near(now - before, alone, 0.05 * alone + 0.3));
        before = now;
    }
}

/* Letters are outlines, not enlarged dots: a big O has soft edges all around,
 * and it is twice as large at twice the size. */
static void test_outlines(D2dRtImpl* rt)
{
    const WORD o = 'O';
    double ink[2];
    for (int k = 0; k < 2; ++k)
    {
        int soft = 0;
        g_font_size = k ? 80.0f : 40.0f;
        draw_text(rt, &o, 1, 20.0f);
        ink[k] = text_ink(rt);
        for (int y = 0; y < 200; ++y)
            for (int x = 0; x < 200; ++x)
                soft += (at(rt, x, y) & 0xFFu) > 20u && (at(rt, x, y) & 0xFFu) < 235u;
        W2A_EXPECT(soft > 60);
    }
    W2A_EXPECT(near(ink[1], 4.0 * ink[0], 0.04 * ink[1]));
    /* Larger than the outline buffer at full precision, and larger than the window. */
    const WORD at_sign = '@';
    g_font_size = 700.0f;
    draw_text(rt, &at_sign, 1, 20.0f);
    W2A_EXPECT(text_ink(rt) > 3000);
    g_font_size = 30000.0f;
    draw_text(rt, &at_sign, 1, -9000.0f);
    W2A_EXPECT(g_gwd_d2d_failed_batches == 0);
    g_font_size = 12.0f;
}

/* Letters outside ASCII are drawn, not replaced by '?'. */
static void test_accents(D2dRtImpl* rt)
{
    const WORD plain = 'e', question = '?', letters[4] = {0xE9 /* e acute */, 0xFC, 0x20AC /* euro */, 0x201C};
    g_font_size = 24.0f;
    draw_text(rt, &question, 1, 20.0f);
    const double q = text_ink(rt);
    draw_text(rt, &plain, 1, 20.0f);
    int top_e = 0, top = 0, bottom = 0;
    ink(rt, 0, 200, 0xFFFFFFFFu, &top_e, &bottom);
    for (int i = 0; i < 4; ++i)
    {
        draw_text(rt, &letters[i], 1, 20.0f);
        W2A_EXPECT(text_ink(rt) > 5.0 && !near(text_ink(rt), q, 0.5));
        ink(rt, 0, 200, 0xFFFFFFFFu, &top, &bottom);
        W2A_EXPECT(top < top_e);
    }
    g_font_size = 12.0f;
}

/* Every line of a list is drawn, however short the lines are: the kernel lays out 32 lines at once. */
static void test_many_lines(void)
{
    WORD list[150], wrapped[200];
    int top = 0, bottom = 0;
    D2dRtImpl* rt = rt_alloc(NULL, (HWND)0x51, 800, 1000);
    const float white[4] = {1, 1, 1, 1}, black[4] = {0, 0, 0, 1};
    const float page[4] = {20, 10, 780, 990}, column[4] = {20, 10, 30, 0};
    void* brush = NULL;
    rt_CreateSolidColorBrush(rt, black, NULL, &brush);
    for (int i = 0; i < 150; ++i)
        list[i] = (WORD) "ab\n"[i % 3];
    for (int i = 0; i < 200; ++i)
        wrapped[i] = (WORD) "w "[i % 2];
    rt_BeginDraw(rt);
    rt_Clear(rt, white);
    rt_DrawText(rt, list, 150, NULL, page, (D2dBrushImpl*)brush, 0, 0);
    W2A_EXPECT(rt_EndDraw(rt, NULL, NULL) == DX_S_OK);
    ink(rt, 0, 800, 0xFFFFFFFFu, &top, &bottom);
    W2A_EXPECT(top < 20 && bottom > 10 + 49 * 13 && bottom < 10 + 50 * 14);
    int rows = 0;
    for (int line = 0; line < 50; ++line) /* 13.5 pixels each */
        for (int y = 10 + line * 27 / 2, found = 0; !found && y < 10 + (line + 1) * 27 / 2; ++y)
            for (int x = 20; !found && x < 40; ++x)
                rows += found = at(rt, x, y) != 0xFFFFFFFFu;
    W2A_EXPECT(rows == 50);

    /* Lines that come from wrapping count as well; this column is one letter wide. */
    rt_BeginDraw(rt);
    rt_Clear(rt, white);
    rt_DrawText(rt, wrapped, 140, NULL, column, (D2dBrushImpl*)brush, 0, 0);
    W2A_EXPECT(rt_EndDraw(rt, NULL, NULL) == DX_S_OK);
    ink(rt, 0, 800, 0xFFFFFFFFu, &top, &bottom);
    W2A_EXPECT(bottom > 10 + 69 * 13);
    brush_Release((D2dBrushImpl*)brush);
    rt_Release(rt);
}

/* ---- Shapes far larger than the target ---------------------------------- */

static void test_endless_shapes(D2dRtImpl* rt, D2dBrushImpl* brush)
{
    const float white[4] = {1, 1, 1, 1};
    const float round[6] = {-100000, -100000, 100000, 100000, 8, 8};
    const float half[6] = {400, -100000, 100000, 100000, 8, 8};
    const float corner[6] = {-100000, -100000, 400, 300, 40, 40};
    const float ellipse[4] = {400, 300, 100000, 100000};
    const float frame[4] = {-100000, 100, 100000, 100000};
    int top = 0, bottom = 0;
    for (int k = 0; k < 5; ++k)
    {
        rt_BeginDraw(rt);
        rt_Clear(rt, white);
        if (k < 3)
            rt_FillRoundedRectangle(rt, k == 0 ? round : k == 1 ? half : corner, brush);
        else if (k == 3)
            rt_FillEllipse(rt, ellipse, brush);
        else
            rt_DrawRectangle(rt, frame, brush, 4.0f, NULL);
        W2A_EXPECT(rt_EndDraw(rt, NULL, NULL) == DX_S_OK);
        const int n = ink(rt, 0, 800, 0xFFFFFFFFu, &top, &bottom);
        if (k == 0 || k == 3)
            W2A_EXPECT(n == 800 * 600);
        if (k == 1)
            W2A_EXPECT(n == 400 * 600);
        if (k == 2)
            W2A_EXPECT(n < 400 * 300 && n > 400 * 300 - 40 * 40 / 4 && at(rt, 399, 299) == 0xFFFFFFFFu);
        if (k == 4)
            W2A_EXPECT(n >= 800 * 4 && n <= 800 * 5 && top >= 97 && bottom <= 102);
    }
}

#include "gwd_d2d1_shapes.h"

/* A frame the window did not get is not a success. */
static void test_present_refused(D2dRtImpl* rt)
{
    g_present_result = 0;
    rt_BeginDraw(rt);
    rt_Clear(rt, NULL);
    W2A_EXPECT(rt_EndDraw(rt, NULL, NULL) != DX_S_OK);
    g_present_result = 1;
    rt_BeginDraw(rt);
    rt_Clear(rt, NULL);
    W2A_EXPECT(rt_EndDraw(rt, NULL, NULL) == DX_S_OK);
}

/* The kernel takes tightly packed rows, so a present keeps the width of the buffer: rows cut to
 * the client width would each start further into the picture. */
static void test_present_size(void)
{
    DxBackBuffer bb;
    int w = 0, h = 0;
    memset(&bb, 0, sizeof(bb));
    bb.width = 640;
    bb.height = 480;
    dx_present_size(&bb, 454, &w, &h);
    W2A_EXPECT(w == 640 && h == 454);
    dx_present_size(&bb, 0, &w, &h);
    W2A_EXPECT(w == 640 && h == 480);
    dx_present_size(&bb, 1000, &w, &h);
    W2A_EXPECT(w == 640 && h == 480);
}

static long long create(UINT w, UINT h, UINT64* handle)
{
    D2dCreateTargetReqC req;
    memset(&req, 0, sizeof(req));
    req.width = w;
    req.height = h;
    const long long rc = gwd_d2d_kernel(D2D_OP_CREATE_TARGET, &req, sizeof(req));
    if (handle)
        *handle = req.out_handle;
    return rc;
}

static void test_quota(void)
{
    /* One process may not take every pixel; another still gets its window. */
    gwd_d2d_set_pid(71);
    int made = 0;
    long long rc = 0;
    while (made < 64 && (rc = create(1920, 1080, NULL)) == 0)
        ++made;
    W2A_EXPECT(made >= 2);
    W2A_EXPECT(rc == -4); /* kD2dSyscallErrNoSpace */
    gwd_d2d_set_pid(72);
    UINT64 h = 0;
    W2A_EXPECT(create(1920, 1080, &h) == 0 && h != 0);
    gwd_d2d_reap(71);
    gwd_d2d_set_pid(71);
    W2A_EXPECT(create(1920, 1080, NULL) == 0);
    /* Sizes no screen has, and sizes that multiply past 32 bits. */
    W2A_EXPECT(create(65536, 65536, NULL) == -1 && create(0x80000000u, 2, NULL) == -1 && create(800, 0, NULL) == -1);
    gwd_d2d_reap(71);
    gwd_d2d_reap(72);
    W2A_EXPECT(gwd_d2d_live() == 0);
}

int main(void)
{
    const float white[4] = {1, 1, 1, 1}, red[4] = {1, 0, 0, 1};
    const DWORD kWhite = 0xFFFFFFFFu, kRed = 0xFFFF0000u;
    setvbuf(stdout, NULL, _IONBF, 0);
    gwd_d2d_set_pid(70);
    W2A_EXPECT(gwd_d2d_load_fonts());

    D2dRtImpl* rt = rt_alloc(NULL, (HWND)0x51, 800, 600);
    W2A_EXPECT(rt != NULL && rt->bb->width == 800);
    W2A_EXPECT(rt->use_kernel && rt->kernel_handle != 0);
    void* brush_out = NULL;
    rt_CreateSolidColorBrush(rt, red, NULL, &brush_out);
    D2dBrushImpl* brush = (D2dBrushImpl*)brush_out;

    /* A rounded rectangle has round corners in a window of any size. */
    const float rr[6] = {300, 200, 500, 400, 40, 40};
    rt_BeginDraw(rt);
    rt_Clear(rt, white);
    rt_FillRoundedRectangle(rt, rr, brush);
    W2A_EXPECT(rt_EndDraw(rt, NULL, NULL) == DX_S_OK && g_presents == 1);
    W2A_EXPECT(at(rt, 0, 0) == kWhite && at(rt, 799, 599) == kWhite);
    W2A_EXPECT(at(rt, 400, 300) == kRed);
    W2A_EXPECT(at(rt, 303, 203) == kWhite);

    /* The second frame changes 20 x 10 pixels, so it does not copy the window. */
    const float small[4] = {10, 20, 30, 30};
    g_gwd_d2d_bytes_read = 0;
    rt_BeginDraw(rt);
    rt_FillRectangle(rt, small, brush);
    W2A_EXPECT(rt_EndDraw(rt, NULL, NULL) == DX_S_OK);
    W2A_EXPECT(at(rt, 10, 20) == kRed && at(rt, 29, 29) == kRed && at(rt, 30, 30) == kWhite);
    W2A_EXPECT(at(rt, 400, 300) == kRed);
    W2A_EXPECT(g_gwd_d2d_bytes_read > 0 && g_gwd_d2d_bytes_read <= 22u * 12u * 4u);

    /* 600 characters: more than one kernel command holds, all drawn, wrapped, inside a clip. */
    WORD text[600];
    for (int i = 0; i < 600; ++i)
        text[i] = (WORD)(i % 6 == 5 ? ' ' : 'a' + i % 26);
    const float layout[4] = {100, 50, 400, 590};
    g_gwd_d2d_glyphs = 0;
    rt_BeginDraw(rt);
    rt_Clear(rt, white);
    rt_PushAxisAlignedClip(rt, layout, 0);
    rt_DrawText(rt, text, 600, NULL, layout, brush, 0, 0);
    rt_PopAxisAlignedClip(rt);
    W2A_EXPECT(rt_EndDraw(rt, NULL, NULL) == DX_S_OK);
    W2A_EXPECT(g_gwd_d2d_glyphs >= 500);
    int top = 0, bottom = 0;
    W2A_EXPECT(ink(rt, 100, 400, kWhite, &top, &bottom) > 2000);
    W2A_EXPECT(top >= 50 && top < 66 && bottom > 150);
    W2A_EXPECT(ink(rt, 0, 100, kWhite, &top, &bottom) == 0 && ink(rt, 401, 800, kWhite, &top, &bottom) == 0);

    /* More commands than one batch holds, inside a clip that must still hold at the end. */
    const float clip[4] = {0, 0, 400, 600};
    rt_BeginDraw(rt);
    rt_Clear(rt, white);
    rt_PushAxisAlignedClip(rt, clip, 0);
    for (int i = 0; i < 200; ++i)
    {
        const float bar[4] = {350, (float)(i * 3), 450, (float)(i * 3 + 1)};
        rt_FillRectangle(rt, bar, brush);
    }
    rt_PopAxisAlignedClip(rt);
    W2A_EXPECT(rt_EndDraw(rt, NULL, NULL) == DX_S_OK);
    W2A_EXPECT(at(rt, 360, 0) == kRed && at(rt, 360, 597) == kRed && at(rt, 360, 598) == kWhite);
    W2A_EXPECT(at(rt, 420, 0) == kWhite && at(rt, 420, 597) == kWhite);

    /* Empty shapes draw nothing; they do not fail the frame. */
    const float empty_clip[4] = {50, 50, 50, 90}, sliver[4] = {5, 5, 5.000001f, 9};
    rt_BeginDraw(rt);
    rt_Clear(rt, white);
    rt_FillRectangle(rt, sliver, brush);
    rt_PushAxisAlignedClip(rt, empty_clip, 0);
    rt_FillRectangle(rt, layout, brush);
    rt_PopAxisAlignedClip(rt);
    W2A_EXPECT(rt_EndDraw(rt, NULL, NULL) == DX_S_OK);
    W2A_EXPECT(ink(rt, 0, 800, kWhite, &top, &bottom) == 0);
    W2A_EXPECT(g_gwd_d2d_failed_batches == 0);

    test_letters_apart(rt, 'D');
    test_letters_apart(rt, 'n');
    for (const char* slim = "tfilj1"; *slim; ++slim)
        test_stem(rt, (WORD)*slim);
    test_line_of_text(rt);
    test_outlines(rt);
    test_accents(rt);
    test_many_lines();
    test_endless_shapes(rt, brush);
    test_cut_shapes(rt, brush, GWD_FILL, 0);
    test_cut_shapes(rt, brush, GWD_DRAW, 6);
    test_outlines_of_shapes(rt, brush);
    test_flat_ellipses(rt, brush);
    test_transformed_shapes(rt, brush);
    W2A_EXPECT(g_gwd_d2d_failed_batches == 0);
    test_present_refused(rt);
    test_present_size();

    brush_Release(brush);
    rt_Release(rt);
    W2A_EXPECT(g_live == 0);
    test_quota();
    return w2a_finish("gwd_d2d1");
}

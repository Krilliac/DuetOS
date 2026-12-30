/* g-win-draw: GdipLoadImageFromFile / GdipCreateBitmapFromFile answered
 * FileNotFound for every file, and the stream forms failed always, so a GDI+
 * program had no pictures. Loads BMP and PNG files through the shipping
 * gdiplus.c, from a fake file system and from an IStream. */
#include "w2a_c_check.h"

#include "gwd_fake_gdi.h"
#include "gwd_image_fixtures.h"

static int g_heap_live = 0;
static void* gp_heap_alloc(unsigned long long n)
{
    ++g_heap_live;
    return malloc(n ? n : 1);
}
static void gp_heap_free(void* p)
{
    if (p)
        --g_heap_live;
    free(p);
}
#define gp_syscall fk_syscall

#define DUETOS_GDIPLUS_HOST_TEST 1
#define __declspec(x)
#include "../../userland/libs/gdiplus/gdiplus.c"
#undef __declspec

static ARGB pixel(void* bmp, int x, int y)
{
    ARGB c = 0x01020304u;
    W2A_EXPECT(GdipBitmapGetPixel(bmp, x, y, &c) == GP_OK);
    return c;
}

/* colour() of gen_gwd_image_fixtures.py */
static ARGB expected(int x, int y, int with_alpha)
{
    const ARGB a = (!with_alpha || (x + y) % 3) ? 255u : 96u;
    return (a << 24) | ((ARGB)((x * 13) & 255) << 16) | ((ARGB)((y * 29) & 255) << 8) | (ARGB)(((x ^ y) * 7) & 255);
}

static GpStatus load(const unsigned char* bytes, unsigned int len, void** bmp)
{
    static const wchar_t16 name[] = {'C', ':', '\\', 'p', 'i', 'c', '\\', '.', '.', '\\', 'a', '.', 'x', 0};
    g_fk_file[0].path = "/disk/0/a.x";
    g_fk_file[0].bytes = bytes;
    g_fk_file[0].len = len;
    *bmp = NULL;
    return GdipLoadImageFromFile(name, bmp);
}

static void check_picture(const unsigned char* bytes, unsigned int len, int with_alpha, const char* what)
{
    void* bmp = NULL;
    UINT w = 0, h = 0;
    const GpStatus st = load(bytes, len, &bmp);
    if (st != GP_OK || !bmp)
    {
        printf("FAIL: %s did not load (status %d)\n", what, st);
        ++g_w2a_failures;
        return;
    }
    W2A_EXPECT(GdipGetImageWidth(bmp, &w) == GP_OK && w == 21);
    W2A_EXPECT(GdipGetImageHeight(bmp, &h) == GP_OK && h == 17);
    int wrong = 0;
    for (int y = 0; y < (int)h; ++y)
        for (int x = 0; x < (int)w; ++x)
            wrong += pixel(bmp, x, y) != expected(x, y, with_alpha);
    if (wrong)
    {
        printf("FAIL: %s has %d wrong pixels\n", what, wrong);
        ++g_w2a_failures;
    }
    GdipDisposeImage(bmp);
}
#define CHECK(file, alpha) check_picture(k_##file, sizeof(k_##file), alpha, #file)

/* An IStream that hands out at most 7 bytes per Read and starts in the middle of something else. */
typedef struct
{
    void** vtbl;
    const unsigned char* bytes;
    unsigned int len, pos;
} FakeStream;

__attribute__((ms_abi)) static int stream_read(void* self, void* dst, unsigned int n, unsigned int* got)
{
    FakeStream* s = (FakeStream*)self;
    n = n > 7u ? 7u : n;
    n = n > s->len - s->pos ? s->len - s->pos : n;
    memcpy(dst, s->bytes + s->pos, n);
    s->pos += n;
    *got = n;
    return n ? 0 : 1; /* S_FALSE at the end */
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    CHECK(png_rgba, 1);
    CHECK(png_rgba_stored, 1);
    CHECK(png_adam7, 1);
    CHECK(png_rgb16, 0);
    CHECK(bmp_24, 0);
    CHECK(bmp_32_top_down, 0);

    void* bmp = NULL;
    W2A_EXPECT(load(k_png_pal2, sizeof(k_png_pal2), &bmp) == GP_OK);
    if (bmp)
    {
        W2A_EXPECT(pixel(bmp, 0, 0) == 0xFFFF0000u && pixel(bmp, 1, 0) == 0x8000FF00u);
        W2A_EXPECT(pixel(bmp, 2, 0) == 0xFF0000FFu && pixel(bmp, 0, 1) == 0xFF090807u &&
                   pixel(bmp, 4, 1) == 0xFF090807u);
        GdipDisposeImage(bmp);
    }
    W2A_EXPECT(load(k_png_grey1, sizeof(k_png_grey1), &bmp) == GP_OK);
    if (bmp)
    {
        W2A_EXPECT(pixel(bmp, 0, 0) == 0xFFFFFFFFu && pixel(bmp, 1, 0) == 0x00000000u &&
                   pixel(bmp, 8, 0) == 0xFFFFFFFFu);
        GdipDisposeImage(bmp);
    }
    W2A_EXPECT(load(k_bmp_4, sizeof(k_bmp_4), &bmp) == GP_OK);
    if (bmp)
    {
        W2A_EXPECT(pixel(bmp, 0, 0) == 0xFF060504u && pixel(bmp, 1, 0) == 0xFF090807u &&
                   pixel(bmp, 2, 0) == 0xFF030201u);
        GdipDisposeImage(bmp);
    }
    W2A_EXPECT(load(k_bmp_565, sizeof(k_bmp_565), &bmp) == GP_OK);
    if (bmp)
    {
        W2A_EXPECT(pixel(bmp, 0, 0) == 0xFFFF0000u && pixel(bmp, 1, 0) == 0xFF00FF00u);
        GdipDisposeImage(bmp);
    }

    /* A stream, and the CreateBitmap names of the same two calls. */
    void* vtbl[14] = {0};
    vtbl[3] = (void*)stream_read;
    FakeStream s = {vtbl, k_png_rgba, sizeof(k_png_rgba), 0};
    W2A_EXPECT(GdipCreateBitmapFromStream(&s, &bmp) == GP_OK && bmp != NULL);
    if (bmp)
    {
        W2A_EXPECT(pixel(bmp, 20, 16) == expected(20, 16, 1));
        GdipDisposeImage(bmp);
    }
    static const wchar_t16 disk_name[] = {'b', '.', 'b', 'm', 'p', 0};
    g_fk_file[1].path = "/disk/0/b.bmp"; /* a relative name is in the current directory */
    g_fk_file[1].bytes = k_bmp_24;
    g_fk_file[1].len = sizeof(k_bmp_24);
    W2A_EXPECT(GdipCreateBitmapFromFile(disk_name, &bmp) == GP_OK && bmp != NULL);
    if (bmp)
        GdipDisposeImage(bmp);

    /* What is missing or no picture is refused with the right status. */
    static const wchar_t16 missing[] = {'n', 'o', 0};
    W2A_EXPECT(GdipLoadImageFromFile(missing, &bmp) == GP_FILE_NOT_FOUND && bmp == NULL);
    W2A_EXPECT(load((const unsigned char*)"hello, this is no picture at all", 32, &bmp) == 13 /* UnknownImageFormat */);
    W2A_EXPECT(load((const unsigned char*)"", 0, &bmp) == 13);
    /* Every truncation, and every single damaged byte, must be survived (the sanitizers watch). */
    unsigned char copy[sizeof(k_png_adam7)];
    for (unsigned int n = 0; n < sizeof(k_png_adam7); ++n)
    {
        unsigned char* exact = (unsigned char*)malloc(n ? n : 1);
        memcpy(exact, k_png_adam7, n);
        W2A_EXPECT(load(exact, n, &bmp) == (n + 12 >= sizeof(k_png_adam7) ? GP_OK : 13));
        if (bmp)
            GdipDisposeImage(bmp);
        free(exact);
        memcpy(copy, k_png_adam7, sizeof(copy));
        copy[n] ^= 0xFFu;
        if (load(copy, sizeof(copy), &bmp) == GP_OK)
            GdipDisposeImage(bmp);
    }
    for (unsigned int n = 0; n < sizeof(k_bmp_565); ++n)
    {
        unsigned char* exact = (unsigned char*)malloc(n ? n : 1);
        memcpy(exact, k_bmp_565, n);
        W2A_EXPECT(load(exact, n, &bmp) == 13);
        free(exact);
    }
    /* Sizes that multiply past any buffer. */
    memcpy(copy, k_png_adam7, sizeof(copy));
    memset(copy + 16, 0x7F, 8);
    W2A_EXPECT(load(copy, sizeof(copy), &bmp) == GP_OUT_OF_MEMORY && bmp == NULL);

    W2A_EXPECT(g_fk_open_files == 0);
    W2A_EXPECT(g_heap_live == 0);
    return w2a_finish("gwd_gdiplus_load");
}

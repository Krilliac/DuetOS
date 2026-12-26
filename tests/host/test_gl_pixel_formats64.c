/* 64-bit opengl32.dll: pixel transfers move the bytes that format and type name,
 * on rows padded to the pixel store alignment. Same checks as the 32-bit test. */
#include "w2a_c_check.h"

#include "gl_host_threads.h"

#include <stdlib.h>

static void* gl_valloc(unsigned long long bytes)
{
    return malloc(bytes ? (size_t)bytes : 1u);
}
static void gl_vfree(void* p)
{
    free(p);
}
static int gl_get_client_size(void* hwnd, int* out_w, int* out_h)
{
    (void)hwnd;
    *out_w = 8;
    *out_h = 8;
    return 1;
}
static void gl_present_client(void* target, int w, int h, const unsigned int* pixels)
{
    (void)target;
    (void)w;
    (void)h;
    (void)pixels;
}

#define DUETOS_OPENGL32_HOST_SHIM 1
#define __declspec(x)
#include "../../userland/libs/opengl32/opengl32.c"
#undef __declspec

#define GL_TEST_NAME "gl_pixel_formats64"
#define GL_TEST_TEXELS() (g_textures[0].rgba)
#include "gl_pixel_formats_checks.h"

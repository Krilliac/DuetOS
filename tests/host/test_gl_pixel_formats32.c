/* 32-bit opengl32.dll: pixel transfers move the bytes that format and type name,
 * on rows padded to the pixel store alignment. Same checks as the 64-bit test. */
#include "w2a_c_check.h"

#include "gl_host_threads.h"

#include <stdlib.h>

static void* gl32_heap_alloc(unsigned bytes)
{
    return malloc(bytes ? bytes : 1u);
}
static void gl32_heap_free(void* p)
{
    free(p);
}
static int gl32_bitblt(void* dc, int w, int h, const void* px)
{
    (void)dc;
    (void)w;
    (void)h;
    (void)px;
    return 1;
}

#define DUETOS_OPENGL32_32_HOST_SHIM 1
#define __declspec(x)
#define __stdcall
#include "../../userland/libs/opengl32_32/opengl32_32.c"
#undef __declspec
#undef __stdcall

#define GL_TEST_NAME "gl_pixel_formats32"
#define GL_TEST_TEXELS() (gl32_find_tex(gl32_current(), 1u, 0)->bgra)
#include "gl_pixel_formats_checks.h"

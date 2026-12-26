/* 32-bit opengl32.dll: glBegin shapes of more vertices than the DLL buffers (256)
 * are drawn whole. Checks shared with the 64-bit test. */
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

#define GL_TEST_NAME "gl_long_primitives32"
#define GL_TEST_BUFFER 256
#include "gl_long_primitives_checks.h"

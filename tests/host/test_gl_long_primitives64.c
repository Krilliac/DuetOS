/* 64-bit opengl32.dll: strips, fans, loops and glBegin shapes of more vertices
 * than the DLL buffers (1024) are drawn whole, and the matrices are combined
 * once per draw. Checks shared with the 32-bit test. */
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

#define GL_TEST_NAME "gl_long_primitives64"
#define GL_TEST_BUFFER 1024
#define GL_TEST_PRODUCTS g_gl_mat_mul_calls
#include "gl_long_primitives_checks.h"

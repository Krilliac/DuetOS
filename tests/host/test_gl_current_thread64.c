/* 64-bit opengl32.dll: the current context belongs to the thread that made it
 * current. Checks shared with the 32-bit test. */
#include "w2a_c_check.h"

#include "gl_host_threads.h"

#include <stdlib.h>

static int g_fail_alloc_at = 0;
static int g_live_allocs = 0;

static void* gl_valloc(unsigned long long bytes)
{
    if (g_fail_alloc_at > 0 && --g_fail_alloc_at == 0)
        return NULL;
    __atomic_add_fetch(&g_live_allocs, 1, __ATOMIC_RELAXED);
    return malloc(bytes ? (size_t)bytes : 1u);
}
static void gl_vfree(void* p)
{
    if (p)
        __atomic_sub_fetch(&g_live_allocs, 1, __ATOMIC_RELAXED);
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

#define GL_TEST_NAME "gl_current_thread64"
#define GL_TEST_CONTEXTS 8
#include "gl_current_thread_checks.h"

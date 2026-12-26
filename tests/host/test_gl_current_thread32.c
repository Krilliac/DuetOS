/* 32-bit opengl32.dll: the current context belongs to the thread that made it
 * current. Checks shared with the 64-bit test. */
#include "w2a_c_check.h"

#include "gl_host_threads.h"

#include <stdlib.h>

static int g_fail_alloc_at = 0;
static int g_live_allocs = 0;

static void* gl32_heap_alloc(unsigned bytes)
{
    if (g_fail_alloc_at > 0 && --g_fail_alloc_at == 0)
        return NULL;
    __atomic_add_fetch(&g_live_allocs, 1, __ATOMIC_RELAXED);
    return malloc(bytes ? bytes : 1u);
}
static void gl32_heap_free(void* p)
{
    if (p)
        __atomic_sub_fetch(&g_live_allocs, 1, __ATOMIC_RELAXED);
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

#define GL_TEST_NAME "gl_current_thread32"
#define GL_TEST_CONTEXTS 4
#include "gl_current_thread_checks.h"

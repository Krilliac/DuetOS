/*
 * gl_thread_smoke - OpenGL contexts and threads from a 64-bit PE. The checks
 * live in gl_thread_tests.h and are shared with the i386 build.
 */
#include "smoke_common.h"

#define GL_TAG "[gl_thread_smoke] "
#include "gl_thread_tests.h"

void __cdecl mainCRTStartup(void)
{
    RunGlThreadTests();
    SmokeFinish("ring3-gl-thread-smoke");
}

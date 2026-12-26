/*
 * pe32_gl_thread - OpenGL contexts and threads from a 32-bit PE. The checks
 * live in ../gl_thread_smoke/gl_thread_tests.h and are shared with the x86_64
 * build.
 */
#include "../smoke_common.h"

#define GL_TAG "[pe32_gl_thread] "
#include "../gl_thread_smoke/gl_thread_tests.h"

void __cdecl mainCRTStartup(void)
{
    RunGlThreadTests();
    SmokeFinish("ring3-pe32-gl-thread");
}

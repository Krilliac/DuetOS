/*
 * pe32_wait - WaitForMultipleObjects from a 32-bit PE. The checks live
 * in ../wait_smoke/wait_tests.h and are shared with the x86_64 build.
 */
#include "../smoke_common.h"

#define WAIT_TAG "[pe32_wait] "
#include "../wait_smoke/wait_tests.h"

void __cdecl mainCRTStartup(void)
{
    RunWaitTests();
    SmokeFinish("ring3-pe32-wait");
}

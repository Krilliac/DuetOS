/*
 * wait_smoke - WaitForMultipleObjects from a 64-bit PE. The checks live
 * in wait_tests.h and are shared with the i386 build, pe32_wait.
 */
#include "smoke_common.h"

#define WAIT_TAG "[wait_smoke] "
#include "wait_tests.h"

void __cdecl mainCRTStartup(void)
{
    RunWaitTests();
    SmokeFinish("ring3-wait-smoke");
}

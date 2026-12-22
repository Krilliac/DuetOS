/* Companion TU isolating msvcp140.c for test_dp_win32_fatal_exit. */
#define __declspec(x) static
#include "../../userland/libs/msvcp140/msvcp140.c"
#undef __declspec

void dp_fatal_msvcp(void)
{
    msvcp_terminate();
}

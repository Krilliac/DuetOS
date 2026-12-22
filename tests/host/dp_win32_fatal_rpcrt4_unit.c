/* Companion TU isolating rpcrt4.c for test_dp_win32_fatal_exit. */
#define __declspec(x) static
#include "../../userland/libs/rpcrt4/rpcrt4.c"
#undef __declspec

void dp_fatal_rpcrt4(long code)
{
    RpcRaiseException(code);
}

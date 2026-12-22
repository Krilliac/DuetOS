/* Companion TU isolating userland/libs/msvcrt_32/msvcrt_32_wide.c for
 * test_dp_win32_msvcrt_32. */
#define __declspec(x) static
#define __cdecl
#define __stdcall
#include "../../userland/libs/msvcrt_32/msvcrt_32_wide.c"
#undef __stdcall
#undef __cdecl
#undef __declspec

int dp_m32_wformat(unsigned short* out, int cap, const unsigned short* fmt, ...)
{
    __builtin_va_list ap;
    __builtin_va_start(ap, fmt);
    const int n = _vsnwprintf(out, (size_t)cap, fmt, ap);
    __builtin_va_end(ap);
    return n;
}

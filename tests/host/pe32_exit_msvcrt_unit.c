/* Companion TU isolating msvcrt_32.c for test_pe32_process_exit_dlls: its
 * exports become file-static, its `int $0x80` calls stay as shipped. */
#define __declspec(x) static
#define __stdcall
#define __cdecl
#include "../../userland/libs/msvcrt_32/msvcrt_32.c"
#undef __cdecl
#undef __stdcall
#undef __declspec

void pe32_exit_msvcrt(int which, int code)
{
    switch (which)
    {
    case 0:
        exit(code);
    case 1:
        _exit(code);
    case 2:
        _amsg_exit(code);
    case 3:
        abort();
    default:
        _assert("a", "b", 1);
    }
}

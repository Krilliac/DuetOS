/* Companion TU isolating ucrtbase_32.c for test_pe32_process_exit_dlls: its
 * exports become file-static, its `int $0x80` calls stay as shipped. */
#define __declspec(x) static
#define __stdcall
#define __cdecl
#include "../../userland/libs/ucrtbase_32/ucrtbase_32.c"
#undef __cdecl
#undef __stdcall
#undef __declspec

void pe32_exit_ucrtbase(int which, int code)
{
    switch (which)
    {
    case 0:
        exit(code);
    case 1:
        _exit(code);
    case 2:
        abort();
    default:
        _invalid_parameter_noinfo_noreturn();
    }
}
void pe32_exit_ucrtbase_thread(unsigned int code)
{
    _endthreadex(code);
}

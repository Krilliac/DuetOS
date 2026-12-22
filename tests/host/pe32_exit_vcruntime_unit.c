/* Companion TU isolating vcruntime140_32.c for test_pe32_process_exit_dlls: its
 * exports become file-static, its `int $0x80` calls stay as shipped. */
#define __declspec(x) static
#define __stdcall
#define __cdecl
#include "../../userland/libs/vcruntime140_32/vcruntime140_32.c"
#undef __cdecl
#undef __stdcall
#undef __declspec

void pe32_exit_vcruntime(int which)
{
    if (which == 0)
        _purecall();
    __report_gsfailure();
}

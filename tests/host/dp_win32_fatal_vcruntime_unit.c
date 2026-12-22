/* Companion TU isolating vcruntime140.c for test_dp_win32_fatal_exit: its
 * exports become file-static so they cannot clash with the host libc. */
/* The one module-level asm block is a COFF section directive for the
 * type_info vftable; the host toolchain cannot assemble it. */
#define __asm__(s) _Static_assert(1, "")
#define __declspec(x) static
#include "../../userland/libs/vcruntime140/vcruntime140.c"
#undef __declspec
#undef __asm__

void dp_fatal_vcruntime(int which)
{
    switch (which)
    {
    case 0:
        _purecall();
    case 1:
        __std_terminate();
    case 2:
        cxx_eh_fatal();
    case 3:
        __CxxUnwind(0, 0, 0, 0);
    case 4:
        __security_check_cookie(__security_cookie ^ 1ULL);
        break;
    case 5:
        __report_gsfailure(0);
    default:
        __report_rangefailure();
    }
}

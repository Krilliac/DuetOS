/* Companion TU isolating kernel32_32.c for test_pe32_process_exit_dlls: its
 * exports become file-static, its `int $0x80` calls stay as shipped. */
/* kernel32_32_misc.c: ExitProcess writes mapped views back first. */
void k32_32_flush_views(void) {}

#define __declspec(x) static
/* The i386 layout checks do not hold for the host's pointers. */
#define _Static_assert(c, m) struct pe32_exit_no_check
#define __stdcall
#define __cdecl
#include "../../userland/libs/kernel32_32/kernel32_32.c"
#undef __cdecl
#undef __stdcall
#undef __declspec
#undef _Static_assert

void pe32_exit_kernel32(unsigned int code)
{
    ExitProcess(code);
}
int pe32_exit_terminate(unsigned long handle, unsigned int code)
{
    return TerminateProcess((HANDLE)handle, code);
}

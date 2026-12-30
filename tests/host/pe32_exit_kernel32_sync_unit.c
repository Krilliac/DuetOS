/* Companion TU isolating kernel32_32_sync.c for test_pe32_process_exit_dlls: its
 * exports become file-static, its `int $0x80` calls stay as shipped. */
/* kernel32_32_startup.c: ExitThread runs the thread's FLS callbacks first. */
void k32_32_fls_thread_exit(void) {}

#define __declspec(x) static
#define __stdcall
#define __cdecl
#include "../../userland/libs/kernel32_32/kernel32_32_sync.c"
#undef __cdecl
#undef __stdcall
#undef __declspec

void pe32_exit_thread(unsigned int code)
{
    ExitThread(code);
}
